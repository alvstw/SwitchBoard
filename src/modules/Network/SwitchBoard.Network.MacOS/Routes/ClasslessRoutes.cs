using SwitchBoard.Network.Domain.Connectivity;

namespace SwitchBoard.Network.MacOS.Routes;

/// <summary>
/// Reads the classless static routes a DHCP lease carries: option 121 of RFC 3442, and option 249, which is the
/// same thing under the number it had before it was a standard. Bytes in, the model's routes out.
/// </summary>
/// <remarks>
/// The option is a run of routes, each written as one byte that says how many leading bits its destination
/// fixes, from 0 to 32, then only as many bytes of the destination as hold those bits, then the four bytes of
/// the router. A router of 0.0.0.0 says the destination is directly on the link.
/// </remarks>
internal static class ClasslessRoutes
{
    /// <summary>The numbers of the two options that carry them.</summary>
    internal static readonly byte[] Options = [121, 249];

    /// <summary>The most routes that are taken from one option. One with more is cut, and says so.</summary>
    internal const int MostRoutes = 256;

    // SECURITY INVARIANT: what a network sent is an opponent's until it has been read. An option that ends in
    // the middle of a route, or names more leading bits than an address has, is said as not understood, with
    // what was read until then: that the lease carries the option at all is the finding, and is never lost.
    public static ClasslessRoutesOption Parse(int code, ReadOnlySpan<byte> option)
    {
        var routes = new List<PushedRoute>();
        Span<byte> destination = stackalloc byte[4];
        for (var at = 0; at < option.Length;)
        {
            if (routes.Count == MostRoutes)
            {
                return new ClasslessRoutesOption(code, routes, Understood: true, CutShort: true);
            }

            int prefixLength = option[at];
            var written = (prefixLength + 7) / 8;
            if (prefixLength > 32 || option.Length - at - 1 < written + 4)
            {
                return new ClasslessRoutesOption(code, routes, Understood: false, CutShort: false);
            }

            destination.Clear();
            option.Slice(at + 1, written).CopyTo(destination);
            if (!HostAddress.TryFromBytes(destination, out var address)
                || !AddressRange.TryCreate(address, prefixLength, out var range)
                || !HostAddress.TryFromBytes(option.Slice(at + 1 + written, 4), out var router))
            {
                return new ClasslessRoutesOption(code, routes, Understood: false, CutShort: false);
            }

            routes.Add(new PushedRoute(range, router.Bits == 0 ? null : router));
            at += 1 + written + 4;
        }

        // An option with nothing in it carries no route and is not what the standard describes.
        return new ClasslessRoutesOption(code, routes, Understood: routes.Count > 0, CutShort: false);
    }
}
