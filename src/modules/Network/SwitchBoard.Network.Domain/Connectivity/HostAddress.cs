using System.Globalization;
using System.Text;

namespace SwitchBoard.Network.Domain.Connectivity;

/// <summary>Which of the two kinds of address a host address, a range, or a route is of.</summary>
public enum IpFamily
{
    IPv4 = 4,
    IPv6 = 6,
}

/// <summary>
/// One IPv4 or IPv6 address, as the model holds it: its family and its bits, and nothing of the system's
/// structure it was read from. Every value of it is an address: there is no text in it to be wrong.
/// </summary>
public readonly record struct HostAddress : IComparable<HostAddress>
{
    private readonly bool _six;

    private HostAddress(bool six, UInt128 bits)
    {
        _six = six;
        Bits = bits;
    }

    public IpFamily Family => _six ? IpFamily.IPv6 : IpFamily.IPv4;

    /// <summary>How many bits an address of this family has.</summary>
    public int Width => _six ? 128 : 32;

    /// <summary>The address as a number, its first byte highest. An IPv4 address is in the low 32 bits.</summary>
    public UInt128 Bits { get; }

    public static HostAddress IPv4(uint bits) => new(false, bits);

    public static HostAddress IPv4(byte first, byte second, byte third, byte fourth) =>
        new(false, ((uint)first << 24) | ((uint)second << 16) | ((uint)third << 8) | fourth);

    public static HostAddress IPv6(UInt128 bits) => new(true, bits);

    /// <summary>The address in 4 or 16 bytes, first byte first. Any other number of bytes is no address.</summary>
    public static bool TryFromBytes(ReadOnlySpan<byte> bytes, out HostAddress address)
    {
        address = default;
        if (bytes.Length is not (4 or 16))
        {
            return false;
        }

        UInt128 bits = 0;
        foreach (var value in bytes)
        {
            bits = (bits << 8) | value;
        }

        address = new HostAddress(bytes.Length == 16, bits);
        return true;
    }

    /// <summary>IPv4 before IPv6, and within a family by number.</summary>
    public int CompareTo(HostAddress other) => _six != other._six ? _six.CompareTo(other._six) : Bits.CompareTo(other.Bits);

    /// <summary>
    /// The address as it is written: four numbers with points, or groups of hexadecimal with colons, in small
    /// letters, the longest run of zero groups written as "::".
    /// </summary>
    public override string ToString()
    {
        if (!_six)
        {
            var four = (uint)Bits;
            return string.Create(CultureInfo.InvariantCulture, $"{four >> 24}.{(four >> 16) & 0xff}.{(four >> 8) & 0xff}.{four & 0xff}");
        }

        Span<ushort> groups = stackalloc ushort[8];
        for (var index = 0; index < 8; index++)
        {
            groups[index] = (ushort)(Bits >> (112 - (16 * index)));
        }

        // The longest run of zero groups, the first of them when two are as long, and only a run of two or more.
        var (runAt, runLength) = (-1, 1);
        for (var index = 0; index < 8; index++)
        {
            var length = 0;
            while (index + length < 8 && groups[index + length] == 0)
            {
                length++;
            }

            if (length > runLength)
            {
                (runAt, runLength) = (index, length);
            }

            index += Math.Max(length - 1, 0);
        }

        var text = new StringBuilder(39);
        for (var index = 0; index < 8; index++)
        {
            if (index == runAt)
            {
                text.Append("::");
                index += runLength - 1;
                continue;
            }

            if (index > 0 && text[^1] != ':')
            {
                text.Append(':');
            }

            text.Append(groups[index].ToString("x", CultureInfo.InvariantCulture));
        }

        return text.ToString();
    }
}
