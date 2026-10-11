using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.MacOS.Routes;

namespace SwitchBoard.Network.MacOS.Tests.Routes;

/// <summary>
/// Builds the kernel's route table as bytes, a record at a time, the way the kernel lays one out: a header of 92
/// bytes and then the socket addresses its bits say it has, each rounded up to four bytes. A test writes the
/// table it wants read, and can write one the kernel never would.
/// </summary>
internal static class RouteMessages
{
    public const int Up = 0x1;
    public const int ThroughGateway = 0x2;
    public const int Host = 0x4;
    public const int Rejects = 0x8;
    public const int Cloning = 0x100;
    public const int LinkLayer = 0x400;
    public const int Static = 0x800;
    public const int Drops = 0x1000;
    public const int ProtocolCloning = 0x10000;
    public const int WasCloned = 0x20000;
    public const int Local = 0x200000;
    public const int Broadcast = 0x400000;
    public const int Multicast = 0x800000;
    public const int Scoped = 0x1000000;
    public const int Condemned = 0x2000000;
    public const int Dead = 0x20000000;
    public const int Global = 0x40000000;

    /// <summary>The interfaces of the made-up Mac, by the numbers its table names them with.</summary>
    public static readonly IReadOnlyDictionary<int, string> Interfaces = new Dictionary<int, string>
    {
        [1] = "lo0",
        [12] = "en0",
        [14] = "en5",
        [22] = "utun8",
        [23] = "utun5",
        [30] = "bridge100",
    };

    public static string? NameOf(int index) => Interfaces.GetValueOrDefault(index);

    public static int IndexOf(string name) => Interfaces.Single(known => known.Value == name).Key;

    /// <summary>
    /// One record. The addresses are given by their place among the eight a record can have: destination,
    /// gateway, mask, and five more that this adapter steps over. One that is null is left out.
    /// </summary>
    public static byte[] Record(int index, int flags, params byte[]?[] addresses)
    {
        var present = 0;
        var body = new List<byte>();
        for (var place = 0; place < addresses.Length; place++)
        {
            if (addresses[place] is not { } address)
            {
                continue;
            }

            present |= 1 << place;
            body.AddRange(address);

            // Each takes a multiple of four bytes, and one of no length still takes four.
            var taken = address.Length == 0 ? 4 : (address.Length + 3) & ~3;
            body.AddRange(new byte[taken - address.Length]);
        }

        return Record(index, flags, present, [.. body]);
    }

    /// <summary>One record with whatever a test says its bits and its body are, true or not.</summary>
    public static byte[] Record(int index, int flags, int present, byte[] body, byte version = 5, byte kind = 0x14, int? length = null)
    {
        var record = new byte[RouteTableParser.HeaderLength + body.Length];
        BinaryPrimitives.WriteUInt16LittleEndian(record, (ushort)(length ?? record.Length));
        record[2] = version;
        record[3] = kind;
        BinaryPrimitives.WriteUInt16LittleEndian(record.AsSpan(4), (ushort)index);
        BinaryPrimitives.WriteInt32LittleEndian(record.AsSpan(8), flags);
        BinaryPrimitives.WriteInt32LittleEndian(record.AsSpan(12), present);

        // What the adapter does not read is filled with something, so that it cannot come to depend on zeroes.
        for (var at = 16; at < RouteTableParser.HeaderLength; at++)
        {
            record[at] = (byte)(0xA0 + (at % 7));
        }

        body.CopyTo(record, RouteTableParser.HeaderLength);
        return record;
    }

    public static byte[] Table(params byte[][] records) => [.. records.SelectMany(record => record)];

    /// <summary>A route that hands its range to a gateway, as the kernel writes one.</summary>
    public static byte[] Through(string range, string gateway, string by, int also = 0)
    {
        var (address, prefixLength, host) = Parsed(range);
        return Record(IndexOf(by), Up | ThroughGateway | (host ? Host : 0) | also, Address(address), Address(gateway), host ? null : Mask(address, prefixLength));
    }

    /// <summary>A route whose range is directly on its link: its gateway is the link itself.</summary>
    public static byte[] DirectlyOn(string range, string by, int also = 0)
    {
        var (address, prefixLength, host) = Parsed(range);
        return Record(IndexOf(by), Up | Cloning | (host ? Host : 0) | also, Address(address), Link(IndexOf(by)), host ? null : Mask(address, prefixLength));
    }

    /// <summary>One neighbour's entry: its address, and a link-level address where a gateway would be.</summary>
    public static byte[] Neighbour(string address, string by, string? hardware, int also = 0) =>
        Record(IndexOf(by), Up | Host | LinkLayer | WasCloned | also, Address(address), Link(IndexOf(by), hardware: hardware));

    /// <summary>An IPv4 or IPv6 socket address: 16 or 28 bytes, with its own length and its family first.</summary>
    public static byte[] Address(string text, ushort embeddedScope = 0, uint scope = 0)
    {
        var parsed = IPAddress.Parse(text).GetAddressBytes();
        if (parsed.Length == 4)
        {
            return [16, RouteTableParser.Inet, 0, 0, .. parsed, 0, 0, 0, 0, 0, 0, 0, 0];
        }

        // The kernel keeps the number of the interface in the third and fourth byte of a link-local address.
        if (embeddedScope != 0)
        {
            BinaryPrimitives.WriteUInt16BigEndian(parsed.AsSpan(2), embeddedScope);
        }

        var six = new byte[28];
        six[0] = 28;
        six[1] = RouteTableParser.Inet6;
        parsed.CopyTo(six, 8);
        BinaryPrimitives.WriteUInt32LittleEndian(six.AsSpan(24), scope);
        return six;
    }

    /// <summary>
    /// A mask as the kernel hands one over: cut short of its trailing zeroes, down to no length at all for a
    /// route for everything, and with a family byte that is no family.
    /// </summary>
    public static byte[] Mask(string ofFamily, int prefixLength)
    {
        var six = IPAddress.Parse(ofFamily).GetAddressBytes().Length == 16;
        var bits = new byte[six ? 16 : 4];
        for (var bit = 0; bit < prefixLength; bit++)
        {
            bits[bit / 8] |= (byte)(0x80 >> (bit % 8));
        }

        var kept = (prefixLength + 7) / 8;
        if (kept == 0)
        {
            return [];
        }

        var from = six ? 8 : 4;
        var mask = new byte[from + kept];
        mask[0] = (byte)mask.Length;
        mask[1] = 0xff;
        for (var at = 2; at < from; at++)
        {
            mask[at] = 0xff;
        }

        bits.AsSpan(0, kept).CopyTo(mask.AsSpan(from));
        return mask;
    }

    /// <summary>A mask written out in full, by its bytes, whatever they are.</summary>
    public static byte[] MaskOf(bool six, params byte[] bits)
    {
        var from = six ? 8 : 4;
        var mask = new byte[from + bits.Length];
        mask[0] = (byte)mask.Length;
        mask[1] = 0xff;
        bits.CopyTo(mask, from);
        return mask;
    }

    /// <summary>
    /// A link-level socket address: the link's number, and, for a neighbour, the hardware address after however
    /// many bytes of name the kernel wrote before it.
    /// </summary>
    public static byte[] Link(int index, byte type = 6, string? hardware = null, string name = "")
    {
        var address = hardware is null ? [] : hardware.Split(':').Select(part => byte.Parse(part, NumberStyles.HexNumber, CultureInfo.InvariantCulture)).ToArray();
        var link = new byte[Math.Max(20, 8 + name.Length + address.Length)];
        link[0] = (byte)link.Length;
        link[1] = RouteTableParser.Link;
        BinaryPrimitives.WriteUInt16LittleEndian(link.AsSpan(2), (ushort)index);
        link[4] = type;
        link[5] = (byte)name.Length;
        link[6] = (byte)address.Length;
        System.Text.Encoding.ASCII.GetBytes(name).CopyTo(link, 8);
        address.CopyTo(link, 8 + name.Length);
        return link;
    }

    // ---- the model's values, for what a test expects -----------------------------------------------------------

    public static HostAddress Host4Or6(string text)
    {
        Assert.True(HostAddress.TryFromBytes(IPAddress.Parse(text).GetAddressBytes(), out var address));
        return address;
    }

    public static AddressRange Range(string text)
    {
        var (address, prefixLength, _) = Parsed(text);
        Assert.True(AddressRange.TryCreate(Host4Or6(address), prefixLength, out var range));
        return range;
    }

    public static HardwareAddress Hardware(string text)
    {
        Assert.True(HardwareAddress.TryFromBytes(text.Split(':').Select(part => byte.Parse(part, NumberStyles.HexNumber, CultureInfo.InvariantCulture)).ToArray(), out var address));
        return address;
    }

    public static InterfaceName Interface(string name) => InterfaceName.Create(name).Value;

    private static (string Address, int PrefixLength, bool Host) Parsed(string range)
    {
        var parts = range.Split('/');
        var width = IPAddress.Parse(parts[0]).GetAddressBytes().Length * 8;
        var prefixLength = parts.Length == 1 ? width : int.Parse(parts[1], CultureInfo.InvariantCulture);
        return (parts[0], prefixLength, parts.Length == 1);
    }
}
