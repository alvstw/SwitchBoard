using System.Globalization;
using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;

namespace SwitchBoard.Network.Domain.Connectivity;

/// <summary>
/// A range of addresses as a route names one: the addresses that share their first
/// <see cref="PrefixLength"/> bits. The bits after those are zero in <see cref="Network"/>, always, so that two
/// ranges that are the same are equal.
/// </summary>
public readonly record struct AddressRange
{
    private AddressRange(HostAddress network, int prefixLength)
    {
        Network = network;
        PrefixLength = prefixLength;
    }

    /// <summary>The first address of the range.</summary>
    public HostAddress Network { get; }

    public int PrefixLength { get; }

    public IpFamily Family => Network.Family;

    /// <summary>Whether it is one address and no more.</summary>
    public bool IsHost => PrefixLength == Network.Width;

    /// <summary>Whether it is every address of its family: what a route for everything names.</summary>
    public bool IsEverything => PrefixLength == 0;

    /// <summary>The first address of the range, as a number.</summary>
    public UInt128 First => Network.Bits;

    /// <summary>The last address of the range, as a number.</summary>
    public UInt128 Last => Network.Bits | Rest(Network.Width, PrefixLength);

    public static Result<AddressRange, Error> Create(HostAddress address, int prefixLength) =>
        TryCreate(address, prefixLength, out var range)
            ? range
            : new InvalidValueError($"A range of {address.Family} addresses fixes between 0 and {address.Width.ToString(CultureInfo.InvariantCulture)} leading bits.");

    /// <summary>
    /// The range that holds an address and fixes that many of its leading bits. Whatever the address has after
    /// them is dropped. A number of bits its family does not have is no range.
    /// </summary>
    public static bool TryCreate(HostAddress address, int prefixLength, out AddressRange range)
    {
        range = default;
        if (prefixLength < 0 || prefixLength > address.Width)
        {
            return false;
        }

        var kept = address.Bits & ~Rest(address.Width, prefixLength);
        range = new AddressRange(address.Family == IpFamily.IPv6 ? HostAddress.IPv6(kept) : HostAddress.IPv4((uint)kept), prefixLength);
        return true;
    }

    /// <summary>The range that is one address.</summary>
    public static AddressRange Of(HostAddress address) => new(address, address.Width);

    public bool Contains(HostAddress address) =>
        address.Family == Family && address.Bits >= First && address.Bits <= Last;

    /// <summary>Whether every address of another range is in this one. A range holds itself.</summary>
    public bool Contains(AddressRange other) =>
        other.Family == Family && other.PrefixLength >= PrefixLength && Contains(other.Network);

    public override string ToString() => string.Create(CultureInfo.InvariantCulture, $"{Network}/{PrefixLength}");

    // The bits a range of that many leading bits leaves free.
    private static UInt128 Rest(int width, int prefixLength)
    {
        var free = width - prefixLength;
        return free switch
        {
            0 => UInt128.Zero,
            128 => UInt128.MaxValue,
            _ => (UInt128.One << free) - 1,
        };
    }
}

/// <summary>The ranges whose meaning is fixed for every network, which the rules decide by.</summary>
public static class KnownRanges
{
    /// <summary>10.0.0.0/8, 172.16.0.0/12, and 192.168.0.0/16: private, by RFC 1918.</summary>
    public static IReadOnlyList<AddressRange> Private { get; } = [V4(10, 0, 8), V4(172, 16, 12), V4(192, 168, 16)];

    /// <summary>100.64.0.0/10: shared between a provider and its customers, by RFC 6598.</summary>
    public static AddressRange Shared { get; } = V4(100, 64, 10);

    /// <summary>169.254.0.0/16: what an interface gives itself, by RFC 3927.</summary>
    public static AddressRange LinkLocal4 { get; } = V4(169, 254, 16);

    /// <summary>127.0.0.0/8.</summary>
    public static AddressRange Loopback4 { get; } = V4(127, 0, 8);

    /// <summary>224.0.0.0/4.</summary>
    public static AddressRange Multicast4 { get; } = V4(224, 0, 4);

    /// <summary>255.255.255.255: every machine on the link.</summary>
    public static AddressRange LimitedBroadcast { get; } = AddressRange.Of(HostAddress.IPv4(uint.MaxValue));

    /// <summary>0.0.0.0/8: "this network", by RFC 1122. Never where a packet is sent.</summary>
    public static AddressRange ThisNetwork4 { get; } = V4(0, 0, 8);

    /// <summary>fc00::/7: unique local, by RFC 4193.</summary>
    public static AddressRange UniqueLocal6 { get; } = V6(0xfc00, 7);

    /// <summary>fe80::/10: what an interface gives itself.</summary>
    public static AddressRange LinkLocal6 { get; } = V6(0xfe80, 10);

    /// <summary>ff00::/8.</summary>
    public static AddressRange Multicast6 { get; } = V6(0xff00, 8);

    /// <summary>2000::/3: the addresses the Internet routes.</summary>
    public static AddressRange GlobalUnicast6 { get; } = V6(0x2000, 3);

    /// <summary>::1.</summary>
    public static AddressRange Loopback6 { get; } = AddressRange.Of(HostAddress.IPv6(UInt128.One));

    /// <summary>
    /// ::/8: reserved by RFC 4291. It holds the unspecified and the loopback address, the IPv4 addresses written
    /// as IPv6, and the prefixes a NAT64 translates from, 64:ff9b::/96 and 64:ff9b:1::/48.
    /// </summary>
    public static AddressRange Reserved6 { get; } = V6(0, 8);

    /// <summary>
    /// The ranges no address of which is ever routed on the Internet: a network's own, a link's own, this Mac's
    /// own, and those that name every machine or a group of them. A range that lies wholly inside one of
    /// these holds no address of the Internet; every other range does.
    /// </summary>
    public static IReadOnlyList<AddressRange> NeverOfTheInternet { get; } =
    [
        .. Private, Shared, LinkLocal4, Loopback4, Multicast4, LimitedBroadcast, ThisNetwork4,
        UniqueLocal6, LinkLocal6, Loopback6, Multicast6,
    ];

    private static AddressRange V4(byte first, byte second, int prefixLength) => Made(HostAddress.IPv4(first, second, 0, 0), prefixLength);

    private static AddressRange V6(ushort firstGroup, int prefixLength) => Made(HostAddress.IPv6((UInt128)firstGroup << 112), prefixLength);

    private static AddressRange Made(HostAddress address, int prefixLength) =>
        AddressRange.TryCreate(address, prefixLength, out var range) ? range : throw new ArgumentOutOfRangeException(nameof(prefixLength));
}
