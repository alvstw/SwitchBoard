using System.Buffers.Binary;
using System.Globalization;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;

namespace SwitchBoard.Network.MacOS.Routes;

/// <summary>
/// Reads the kernel's route table as the kernel hands it over: bytes in, the model's routes out, and nothing of
/// the kernel's structures past this file. The table is a run of records, each a header and then the socket
/// addresses the header says it has.
/// </summary>
/// <remarks>
/// <para>
/// What is relied on, each with where it is declared. All of it was verified against the macOS SDK (MacOSX.sdk
/// 27.0 of Xcode, on macOS 27.0.1), compiled for arm64 and for x86_64 with a static assertion for each size,
/// offset, and constant; the two kinds of Mac agree on every one.
/// </para>
/// <para>
/// net/route.h, <c>struct rt_msghdr2</c>, 92 bytes: <c>rtm_msglen</c> at 0, two bytes, the record's whole
/// length; <c>rtm_version</c> at 2, RTM_VERSION 5; <c>rtm_type</c> at 3, RTM_GET2 0x14; <c>rtm_index</c> at 4,
/// two bytes, the interface's number; <c>rtm_flags</c> at 8, four bytes; <c>rtm_addrs</c> at 12, four bytes,
/// one bit for each socket address that follows, in the order of the bits: RTA_DST 0x1, RTA_GATEWAY 0x2,
/// RTA_NETMASK 0x4, RTA_GENMASK 0x8, RTA_IFP 0x10, RTA_IFA 0x20, RTA_AUTHOR 0x40, RTA_BRD 0x80, and no other.
/// The flags: RTF_UP 0x1, RTF_GATEWAY 0x2, RTF_HOST 0x4, RTF_REJECT 0x8, RTF_LLINFO 0x400, RTF_BLACKHOLE
/// 0x1000, RTF_WASCLONED 0x20000, RTF_LOCAL 0x200000, RTF_BROADCAST 0x400000, RTF_MULTICAST 0x800000,
/// RTF_IFSCOPE 0x1000000, RTF_CONDEMNED 0x2000000, RTF_DEAD 0x20000000.
/// </para>
/// <para>
/// sys/socket.h: every socket address begins with its own length, one byte, and its family, one byte: AF_INET
/// 2, AF_LINK 18, AF_INET6 30. netinet/in.h, <c>struct sockaddr_in</c>, 16 bytes, <c>sin_addr</c> at 4.
/// netinet6/in6.h, <c>struct sockaddr_in6</c>, 28 bytes, <c>sin6_addr</c> at 8, sixteen bytes. net/if_dl.h,
/// <c>struct sockaddr_dl</c>: <c>sdl_nlen</c> at 5, <c>sdl_alen</c> at 6, <c>sdl_slen</c> at 7, and
/// <c>sdl_data</c> at 8, which holds the interface's name and then its link-level address.
/// </para>
/// <para>
/// One rule is in no header of the SDK: consecutive socket addresses are each rounded up to a multiple of four
/// bytes, and one of length zero still takes four. It is the kernel's own, ROUNDUP32 in bsd/net/rtsock.c, and
/// the same in the source of the system's netstat. It is held here by every record itself: the addresses a
/// record says it has must end exactly where the record does, or the table is not read. A mask is cut short
/// of its trailing zeroes by the kernel, down to no length at all for a route for everything, and its family
/// byte is not a family; it is read by the family of the destination.
/// </para>
/// </remarks>
internal static class RouteTableParser
{
    internal const int HeaderLength = 92;
    internal const byte Version = 5;
    internal const byte WithParent = 0x14;

    internal const int LengthAt = 0;
    internal const int VersionAt = 2;
    internal const int KindAt = 3;
    internal const int InterfaceAt = 4;
    internal const int FlagsAt = 8;
    internal const int AddressesAt = 12;

    internal const int Up = 0x1;
    internal const int ThroughGateway = 0x2;
    internal const int Host = 0x4;
    internal const int Rejects = 0x8;
    internal const int LinkLayer = 0x400;
    internal const int Drops = 0x1000;
    internal const int WasCloned = 0x20000;
    internal const int Local = 0x200000;
    internal const int Broadcast = 0x400000;
    internal const int Multicast = 0x800000;
    internal const int Scoped = 0x1000000;
    internal const int Condemned = 0x2000000;
    internal const int Dead = 0x20000000;

    internal const int Destination = 0;
    internal const int Gateway = 1;
    internal const int Mask = 2;
    internal const int MostAddresses = 8;

    internal const byte Inet = 2;
    internal const byte Link = 18;
    internal const byte Inet6 = 30;

    private const int Inet4AddressAt = 4;
    private const int Inet6AddressAt = 8;
    private const int LinkNameLengthAt = 5;
    private const int LinkAddressLengthAt = 6;
    private const int LinkSelectorLengthAt = 7;
    private const int LinkDataAt = 8;

    /// <summary>The most routes that are taken. A table with more is cut, and says so.</summary>
    internal const int MostRoutes = RouteConsts.MostRoutes;

    // SECURITY INVARIANT: what the kernel hands over is read as input. Every record's own length is honoured
    // and bounded: a record shorter than its header, longer than what is left, of another version or kind, or
    // whose addresses do not end where it ends, ends the reading as not read. Nothing that was read until then
    // is kept: a table that was half understood is never taken for a short table.
    public static Observed<RouteTable> Parse(ReadOnlySpan<byte> table, InterfaceNameCall nameOf)
    {
        var routes = new List<Route>();
        var names = new Dictionary<int, InterfaceName>();
        var cutShort = false;
        Span<Range> addresses = stackalloc Range[MostAddresses];
        for (var at = 0; at < table.Length;)
        {
            var left = table.Length - at;
            if (left < HeaderLength)
            {
                return NotUnderstood("It ends in the middle of a record.");
            }

            var record = table[at..];
            int length = BinaryPrimitives.ReadUInt16LittleEndian(record[LengthAt..]);
            if (length < HeaderLength)
            {
                return NotUnderstood("It holds a record that is shorter than its own header.");
            }

            if (length > left)
            {
                return NotUnderstood("It holds a record that is longer than what is left of the table.");
            }

            record = record[..length];
            if (record[VersionAt] != Version)
            {
                return NotUnderstood("It holds a record of another version than the one that is read.");
            }

            if (record[KindAt] != WithParent)
            {
                return NotUnderstood("It holds a record of another kind than a route.");
            }

            // SECURITY INVARIANT: the number of routes taken has a cap, and a table that is cut says so. What
            // was not taken was not looked at, and nothing is in order by it.
            if (routes.Count == MostRoutes)
            {
                cutShort = true;
                break;
            }

            if (!TryWalk(record, addresses, out var why))
            {
                return NotUnderstood(why);
            }

            var destination = record[addresses[Destination]];
            if (destination.Length < 2)
            {
                return NotUnderstood("It holds a route without a destination.");
            }

            // Only the two families the model has. A route of another family is left out, never fatal.
            var family = destination[1];
            if (family is Inet or Inet6)
            {
                if (!TryRead(record, addresses, family, names, nameOf, out var route, out why))
                {
                    return NotUnderstood(why);
                }

                routes.Add(route);
            }

            at += length;
        }

        // No Mac has a table with nothing in it: its own loopback is always there. Handed one, this account was
        // not told, and that is never the same as nothing leaving this Mac.
        return routes.Count == 0
            ? NotUnderstood("It holds no route at all, which no Mac's table does.")
            : Observed<RouteTable>.Of(new RouteTable(routes, cutShort));
    }

    // Where each socket address of a record is. They follow the header in the order of their bits, each
    // rounded up to four bytes, and they end exactly where the record ends.
    private static bool TryWalk(ReadOnlySpan<byte> record, Span<Range> addresses, out string why)
    {
        addresses.Clear();
        var present = BinaryPrimitives.ReadInt32LittleEndian(record[AddressesAt..]);
        if ((present & ~((1 << MostAddresses) - 1)) != 0)
        {
            why = "It holds a record with a kind of address that is not known.";
            return false;
        }

        var at = HeaderLength;
        for (var index = 0; index < MostAddresses; index++)
        {
            if ((present & (1 << index)) == 0)
            {
                continue;
            }

            if (at >= record.Length)
            {
                why = "It holds a record that ends before the addresses it says it has.";
                return false;
            }

            int length = record[at];
            var taken = length == 0 ? 4 : (length + 3) & ~3;
            if (taken > record.Length - at)
            {
                why = "It holds a record with an address that runs past the record's end.";
                return false;
            }

            addresses[index] = new Range(at, at + length);
            at += taken;
        }

        if (at != record.Length)
        {
            why = "It holds a record whose addresses do not end where the record ends.";
            return false;
        }

        why = string.Empty;
        return true;
    }

    private static bool TryRead(
        ReadOnlySpan<byte> record,
        ReadOnlySpan<Range> addresses,
        byte family,
        Dictionary<int, InterfaceName> names,
        InterfaceNameCall nameOf,
        out Route route,
        out string why)
    {
        route = null!;
        var flags = BinaryPrimitives.ReadInt32LittleEndian(record[FlagsAt..]);
        if (!TryAddress(record[addresses[Destination]], out var address))
        {
            why = "It holds a route whose destination is shorter than an address.";
            return false;
        }

        int prefixLength;
        if ((flags & Host) != 0)
        {
            prefixLength = address.Width;
        }
        else if (!TryPrefix(record, addresses, family, out prefixLength, out why))
        {
            return false;
        }

        if (!AddressRange.TryCreate(address, prefixLength, out var range))
        {
            why = "It holds a route whose mask is longer than its address.";
            return false;
        }

        // A route is judged by its interface. One whose interface has no name, or one that is no name, cannot
        // be told from the tunnel's or from any other, so the table is not read.
        int index = BinaryPrimitives.ReadUInt16LittleEndian(record[InterfaceAt..]);
        if (!names.TryGetValue(index, out var name))
        {
            if (!InterfaceName.TryCreate(nameOf(index), out name))
            {
                why = "It holds a route by an interface that macOS gives no name for.";
                return false;
            }

            names[index] = name;
        }

        HostAddress? gateway = null;
        HardwareAddress? hardware = null;
        var through = record[addresses[Gateway]];
        if (through.Length >= 2)
        {
            if (through[1] is Inet or Inet6)
            {
                if (!TryAddress(through, out var by))
                {
                    why = "It holds a route whose gateway is shorter than an address.";
                    return false;
                }

                gateway = by;
            }
            else if (through[1] == Link && !TryHardwareAddress(through, out hardware))
            {
                why = "It holds a route whose link-level address runs past its own end.";
                return false;
            }
        }

        route = new Route(range, name, gateway, hardware, TraitsOf(flags));
        why = string.Empty;
        return true;
    }

    // An IPv4 or IPv6 address out of its socket address. The kernel keeps the number of an interface in bytes
    // 2 and 3 of a link-local IPv6 address, and of a multicast one that does not leave the link; they are not
    // part of the address, and the system's own netstat clears them the same way.
    private static bool TryAddress(ReadOnlySpan<byte> socketAddress, out HostAddress address)
    {
        address = default;
        if (socketAddress.Length < 2)
        {
            return false;
        }

        if (socketAddress[1] == Inet)
        {
            return socketAddress.Length >= Inet4AddressAt + 4 && HostAddress.TryFromBytes(socketAddress.Slice(Inet4AddressAt, 4), out address);
        }

        if (socketAddress[1] != Inet6 || socketAddress.Length < Inet6AddressAt + 16)
        {
            return false;
        }

        Span<byte> bytes = stackalloc byte[16];
        socketAddress.Slice(Inet6AddressAt, 16).CopyTo(bytes);
        var linkLocal = bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80;
        var multicastOnTheLink = bytes[0] == 0xff && (bytes[1] & 0x0f) is 1 or 2;
        if (linkLocal || multicastOnTheLink)
        {
            bytes[2] = 0;
            bytes[3] = 0;
        }

        return HostAddress.TryFromBytes(bytes, out address);
    }

    // How many leading bits a route's mask fixes. The mask is as long as the kernel left it: what it leaves off
    // is zero. A route that is no single address and has no mask, and a mask whose bits are not all at the
    // front, are not what this was verified against, and are refused.
    private static bool TryPrefix(ReadOnlySpan<byte> record, ReadOnlySpan<Range> addresses, byte family, out int prefixLength, out string why)
    {
        prefixLength = 0;
        var present = BinaryPrimitives.ReadInt32LittleEndian(record[AddressesAt..]);
        if ((present & (1 << Mask)) == 0)
        {
            why = "It holds a route that is no single address and has no mask.";
            return false;
        }

        var mask = record[addresses[Mask]];
        var (from, width) = family == Inet ? (Inet4AddressAt, 4) : (Inet6AddressAt, 16);
        var ended = false;
        for (var index = 0; index < width; index++)
        {
            var value = from + index < mask.Length ? mask[from + index] : (byte)0;
            for (var bit = 7; bit >= 0; bit--)
            {
                if ((value & (1 << bit)) == 0)
                {
                    ended = true;
                }
                else if (ended)
                {
                    why = "It holds a route whose mask is not a run of leading bits.";
                    return false;
                }
                else
                {
                    prefixLength++;
                }
            }
        }

        why = string.Empty;
        return true;
    }

    // The hardware address of a neighbour, out of a link-level socket address. One of six bytes is taken; a
    // link whose addresses are of another length, and an entry that has none yet, have no hardware address.
    private static bool TryHardwareAddress(ReadOnlySpan<byte> socketAddress, out HardwareAddress? hardware)
    {
        hardware = null;
        if (socketAddress.Length < LinkDataAt)
        {
            return false;
        }

        int name = socketAddress[LinkNameLengthAt];
        int address = socketAddress[LinkAddressLengthAt];
        int selector = socketAddress[LinkSelectorLengthAt];
        if (LinkDataAt + name + address + selector > socketAddress.Length)
        {
            return false;
        }

        if (HardwareAddress.TryFromBytes(socketAddress.Slice(LinkDataAt + name, address), out var read))
        {
            hardware = read;
        }

        return true;
    }

    private static RouteTraits TraitsOf(int flags)
    {
        var traits = RouteTraits.None;

        // A route the kernel is taking down is in the table and is not used.
        traits |= (flags & Up) != 0 && (flags & (Condemned | Dead)) == 0 ? RouteTraits.Up : RouteTraits.None;
        traits |= (flags & ThroughGateway) != 0 ? RouteTraits.ThroughGateway : RouteTraits.None;
        traits |= (flags & LinkLayer) != 0 ? RouteTraits.Neighbour : RouteTraits.None;
        traits |= (flags & Scoped) != 0 ? RouteTraits.Scoped : RouteTraits.None;
        traits |= (flags & Local) != 0 ? RouteTraits.ThisMacsOwn : RouteTraits.None;
        traits |= (flags & Broadcast) != 0 ? RouteTraits.Broadcast : RouteTraits.None;
        traits |= (flags & Multicast) != 0 ? RouteTraits.Multicast : RouteTraits.None;
        traits |= (flags & WasCloned) != 0 ? RouteTraits.Cloned : RouteTraits.None;
        traits |= (flags & (Rejects | Drops)) != 0 ? RouteTraits.Refusing : RouteTraits.None;
        return traits;
    }

    private static Observed<RouteTable> NotUnderstood(string what) => Observed<RouteTable>.Not(
        RouteNotToldReason.NotUnderstood,
        string.Create(CultureInfo.InvariantCulture, $"The kernel's route table is not what it was when this was verified. {what}"));
}
