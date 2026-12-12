using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace SwitchBoard.Network.Http;

/// <summary>Admission rules shared by unprivileged downloads and direct HTTPS probes.</summary>
public static class OutboundAddressPolicy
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

    private static bool IsDomain(string host, string domain) =>
        host.Equals(domain, StringComparison.OrdinalIgnoreCase)
        || host.EndsWith("." + domain, StringComparison.OrdinalIgnoreCase);

    internal static bool HasControls(string text)
    {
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

    internal static SocketsHttpHandler CreateHandler(
        Func<string, CancellationToken, Task<IPAddress[]>>? resolve = null) => new()
        {
            UseProxy = false,
            UseCookies = false,
            AllowAutoRedirect = false,
            ActivityHeadersPropagator = null,
            MaxResponseHeadersLength = 16,
            MaxResponseDrainSize = 0,
            PooledConnectionLifetime = TimeSpan.Zero,
            ConnectCallback = async (context, token) =>
            {
                var endpoint = context.DnsEndPoint;
                var addresses = resolve is null
                    ? await Dns.GetHostAddressesAsync(endpoint.Host, token)
                    : await resolve(endpoint.Host, token);

                // SECURITY INVARIANT: INV-OUTBOUND-SSRF-GUARD
                // Reject mixed answers and connect only to the checked addresses. TLS still uses the original name.
                if (addresses.Length == 0 || addresses.Any(IsBlockedIpAddress))
                {
                    throw new BlockedAddressException();
                }

                var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                try
                {
                    await socket.ConnectAsync(addresses, endpoint.Port, token);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch
                {
                    socket.Dispose();
                    throw;
                }
            },
        };

    internal sealed class BlockedAddressException : IOException;
}
