using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;

namespace SwitchBoard.Network.MacOS.Routes;

/// <summary>
/// Reads the router the system itself resolved for this Mac's primary service: the hardware address it found
/// for the router when it configured the link, the address it found it for, and the interface of the service.
/// It asks the system's configuration by its public call for a value, and nothing else.
/// </summary>
/// <remarks>
/// <para>
/// It is input. What is handed over is checked for its kind before it is treated as that kind, each text is
/// bounded before it is copied, and each is then held to exactly the form it is written in: six pairs of
/// hexadecimal digits with colons, four numbers with points, an interface's name. What is not of that form is
/// not understood, and never an address that is made the best of.
/// </para>
/// <para>
/// Verified on macOS 27.0.1, as a standard account in a login session: the primary service's entry for IPv4
/// holds the two values as text of those two forms, with the name of the service's interface, and the address
/// is the router's. The kernel hands such an account no neighbour's entry for the gateway, which is why this is
/// read at all. What it is worth is the rules' to say, and they say it wherever they use it.
/// </para>
/// </remarks>
internal sealed class RouterReader(PrimaryService service)
{
    private const string TheHardwareAddress = "The hardware address the system's configuration resolved for the router";
    private const string TheAddress = "The address the system's configuration resolved a hardware address for";
    private const string TheInterface = "The interface of the primary service in the system's configuration";

    /// <summary>
    /// What the system's configuration holds of the router it resolved: one, or that it holds none, or that it
    /// could not be read. It does not throw for what it finds.
    /// </summary>
    public Observed<RouterSaid> Read() => service.Read(StoreEntity.IPv4, RouterSaid.Nothing, static entry =>
    {
        // The system has resolved no router for this service: a link that is point to point, one that is set
        // by hand to a router that does not answer, or one that is still being configured.
        var read = entry.Text(StoreKey.ResolvedHardwareAddress, out var hardwareText);
        if (read == TextRead.NotThere)
        {
            return Observed<RouterSaid>.Of(RouterSaid.Nothing);
        }

        if (read != TextRead.Read)
        {
            return NotRead(read, TheHardwareAddress);
        }

        if (!TryHardwareAddress(hardwareText, out var hardware))
        {
            return NotUnderstood($"{TheHardwareAddress} is not six pairs of hexadecimal digits with colons between them.");
        }

        // The two are set together. One without the other is not what was verified, and is not made the best of.
        read = entry.Text(StoreKey.ResolvedAddress, out var addressText);
        if (read != TextRead.Read)
        {
            return NotRead(read, TheAddress);
        }

        if (!TryAddress(addressText, out var address))
        {
            return NotUnderstood($"{TheAddress} is not four numbers with points between them.");
        }

        read = entry.Text(StoreKey.InterfaceName, out var interfaceText);
        if (read != TextRead.Read)
        {
            return NotRead(read, TheInterface);
        }

        return InterfaceName.TryCreate(interfaceText, out var name)
            ? Observed<RouterSaid>.Of(new RouterSaid(new ResolvedRouter(address, hardware, name)))
            : NotUnderstood($"{TheInterface} is not an interface's name.");
    });

    /// <summary>Exactly six pairs of hexadecimal digits with a colon between each two, and nothing else.</summary>
    internal static bool TryHardwareAddress(ReadOnlySpan<char> text, out HardwareAddress address)
    {
        address = default;
        if (text.Length != (HardwareAddress.Length * 3) - 1)
        {
            return false;
        }

        Span<byte> bytes = stackalloc byte[HardwareAddress.Length];
        for (var index = 0; index < text.Length; index++)
        {
            var character = text[index];
            if (index % 3 == 2)
            {
                if (character != ':')
                {
                    return false;
                }

                continue;
            }

            if (!char.IsAsciiHexDigit(character))
            {
                return false;
            }

            var digit = char.IsAsciiDigit(character) ? character - '0' : (character | 0x20) - 'a' + 10;
            bytes[index / 3] = (byte)((bytes[index / 3] << 4) | digit);
        }

        return HardwareAddress.TryFromBytes(bytes, out address);
    }

    /// <summary>
    /// Exactly four numbers from 0 to 255 with a point between each two, written as a number is: no sign, no
    /// space, and no zero in front of another digit.
    /// </summary>
    internal static bool TryAddress(ReadOnlySpan<char> text, out HostAddress address)
    {
        address = default;
        Span<byte> bytes = stackalloc byte[4];
        var part = 0;
        var digits = 0;
        var value = 0;
        foreach (var character in text)
        {
            if (character == '.')
            {
                if (digits == 0 || part == 3)
                {
                    return false;
                }

                bytes[part++] = (byte)value;
                digits = 0;
                value = 0;
                continue;
            }

            if (!char.IsAsciiDigit(character) || (digits > 0 && value == 0))
            {
                return false;
            }

            value = (value * 10) + (character - '0');
            digits++;
            if (value > byte.MaxValue)
            {
                return false;
            }
        }

        if (digits == 0 || part != 3)
        {
            return false;
        }

        bytes[part] = (byte)value;
        return HostAddress.TryFromBytes(bytes, out address);
    }

    private static Observed<RouterSaid> NotRead(TextRead read, string what) => read switch
    {
        TextRead.NotThere => NotUnderstood($"{what} is not there, though the hardware address it resolved is."),
        TextRead.TooLong => Observed<RouterSaid>.Not(RouteNotToldReason.TooMuch, $"{what} is longer than the {PrimaryService.MostTextCharacters} characters that are read."),
        _ => NotUnderstood($"{what} is not text."),
    };

    private static Observed<RouterSaid> NotUnderstood(string because) => Observed<RouterSaid>.Not(RouteNotToldReason.NotUnderstood, because);
}
