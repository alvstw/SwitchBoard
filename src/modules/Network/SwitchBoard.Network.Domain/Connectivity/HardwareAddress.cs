using System.Globalization;

namespace SwitchBoard.Network.Domain.Connectivity;

/// <summary>
/// The hardware address of a machine on a link: the six bytes an Ethernet or Wi-Fi interface answers to. A
/// link whose addresses are of another length has none here.
/// </summary>
public readonly record struct HardwareAddress
{
    /// <summary>How many bytes one has.</summary>
    public const int Length = 6;

    private readonly ulong _bits;

    private HardwareAddress(ulong bits) => _bits = bits;

    /// <summary>
    /// 02:00:00:00:00:00: what the kernel puts in place of a hardware address for a caller it does not tell
    /// them to. It is no machine's address, and is never compared as one.
    /// </summary>
    public static HardwareAddress Withheld { get; } = new(0x0200_0000_0000);

    /// <summary>Whether it is the kernel's stand-in for an address it held back.</summary>
    public bool IsWithheld => this == Withheld;

    /// <summary>The address in exactly six bytes, as they go on the wire.</summary>
    public static bool TryFromBytes(ReadOnlySpan<byte> bytes, out HardwareAddress address)
    {
        address = default;
        if (bytes.Length != Length)
        {
            return false;
        }

        ulong bits = 0;
        foreach (var value in bytes)
        {
            bits = (bits << 8) | value;
        }

        address = new HardwareAddress(bits);
        return true;
    }

    /// <summary>Six pairs of hexadecimal digits in small letters, with colons between them.</summary>
    public override string ToString() => string.Create(
        CultureInfo.InvariantCulture,
        $"{(byte)(_bits >> 40):x2}:{(byte)(_bits >> 32):x2}:{(byte)(_bits >> 24):x2}:{(byte)(_bits >> 16):x2}:{(byte)(_bits >> 8):x2}:{(byte)_bits:x2}");
}
