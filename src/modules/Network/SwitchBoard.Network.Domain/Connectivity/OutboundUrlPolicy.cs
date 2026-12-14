using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace SwitchBoard.Network.Domain.Connectivity;

/// <summary>
/// Shared SSRF admission rules enforced uniformly across unprivileged asset/feed downloads,
/// direct HTTPS probes, Daemon delay-test validation, and Root controller delay probes.
/// </summary>
public static class OutboundUrlPolicy
{
    private static readonly IPNetwork[] BlockedIpv4 =
    [
        IPNetwork.Parse("0.0.0.0/8"),
        IPNetwork.Parse("10.0.0.0/8"),
        IPNetwork.Parse("100.64.0.0/10"),
        IPNetwork.Parse("127.0.0.0/8"),
        IPNetwork.Parse("169.254.0.0/16"),
        IPNetwork.Parse("172.16.0.0/12"),
        IPNetwork.Parse("192.0.0.0/24"),
        IPNetwork.Parse("192.0.2.0/24"),
        IPNetwork.Parse("192.88.99.0/24"),
        IPNetwork.Parse("192.168.0.0/16"),
        IPNetwork.Parse("198.18.0.0/15"),
        IPNetwork.Parse("198.51.100.0/24"),
        IPNetwork.Parse("203.0.113.0/24"),
        IPNetwork.Parse("224.0.0.0/4"),
        IPNetwork.Parse("240.0.0.0/4"),
    ];

    // Restrict native IPv6 to global unicast, excluding transition, benchmark and documentation prefixes.
    private static readonly IPNetwork GlobalUnicast = IPNetwork.Parse("2000::/3");
    private static readonly IPNetwork[] BlockedIpv6 =
    [
        IPNetwork.Parse("2001::/32"),
        IPNetwork.Parse("2001:2::/48"),
        IPNetwork.Parse("2001:db8::/32"),
        IPNetwork.Parse("2002::/16"),
        IPNetwork.Parse("3fff::/20"),
    ];

    public static bool IsBlockedIpAddress(IPAddress ip)
    {
        ArgumentNullException.ThrowIfNull(ip);

        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6 && (ip.ScopeId != 0 || !GlobalUnicast.Contains(ip)))
        {
            return true;
        }

        foreach (var prefix in ip.AddressFamily == AddressFamily.InterNetwork ? BlockedIpv4 : BlockedIpv6)
        {
            if (prefix.Contains(ip))
            {
                return true;
            }
        }

        return false;
    }

    // SECURITY INVARIANT: INV-OUTBOUND-SSRF-GUARD
    // Only well-formed HTTPS URLs with non-private, non-local public hosts and zero userinfo or control chars are allowed.
    public static bool IsAllowed(Uri? uri)
    {
        if (uri is not { IsAbsoluteUri: true } || uri.Scheme != Uri.UriSchemeHttps || uri.Port == 0
            || uri.UserInfo.Length != 0 || uri.GetLeftPart(UriPartial.Authority).Contains('@')
            || !uri.IsWellFormedOriginalString() || HasControls(uri.OriginalString))
        {
            return false;
        }

        try
        {
            var host = uri.IdnHost.TrimEnd('.');
            if (IPAddress.TryParse(host, out var address))
            {
                return !IsBlockedIpAddress(address);
            }

            return uri.HostNameType == UriHostNameType.Dns && host.Length > 0
                && !IsDomain(host, "localhost") && !IsDomain(host, "local")
                && !IsDomain(host, "internal") && !IsDomain(host, "home.arpa");
        }
        catch (UriFormatException)
        {
            return false;
        }
    }

    public static bool HasControls(string text)
    {
        ArgumentNullException.ThrowIfNull(text);

        foreach (var rune in Uri.UnescapeDataString(text).EnumerateRunes())
        {
            if (Rune.GetUnicodeCategory(rune) is UnicodeCategory.Control or UnicodeCategory.Format
                or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator)
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsDomain(string host, string domain) =>
        host.Equals(domain, StringComparison.OrdinalIgnoreCase)
        || host.EndsWith("." + domain, StringComparison.OrdinalIgnoreCase);
}
