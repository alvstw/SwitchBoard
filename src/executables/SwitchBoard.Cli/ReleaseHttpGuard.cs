using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using SwitchBoard.Kernel;

namespace SwitchBoard.Cli;

internal static class ReleaseHttpGuard
{
    private const int MaxRedirects = 3;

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

    private static readonly IPNetwork GlobalUnicast = IPNetwork.Parse("2000::/3");
    private static readonly IPNetwork[] BlockedIpv6 =
    [
        IPNetwork.Parse("2001::/32"),
        IPNetwork.Parse("2001:2::/48"),
        IPNetwork.Parse("2001:db8::/32"),
        IPNetwork.Parse("2002::/16"),
        IPNetwork.Parse("3fff::/20"),
    ];

    internal static async Task<Result<HttpResponseMessage>> SendFollowingCheckedRedirectsAsync(
        HttpClient client, Uri target, CancellationToken callerCt, CancellationToken deadlineCt)
    {
        for (var redirects = 0; ; redirects++)
        {
            deadlineCt.ThrowIfCancellationRequested();
            // SECURITY INVARIANT: INV-OUTBOUND-SSRF-GUARD. Admit every hop before the handler sees it.
            if (!IsAllowedUrl(target))
            {
                return new SecurityViolationError("The download URL is not permitted.");
            }

            HttpResponseMessage response;
            try
            {
                response = await client.GetAsync(target, HttpCompletionOption.ResponseHeadersRead, deadlineCt);
            }
            catch (OperationCanceledException) when (!callerCt.IsCancellationRequested)
            {
                return new UnavailableError("The release download timed out.");
            }
            catch (HttpRequestException ex) when (ex.GetBaseException() is BlockedAddressException)
            {
                return new SecurityViolationError("The release host resolved to a prohibited address.");
            }
            catch (Exception ex) when (ex is HttpRequestException or IOException)
            {
                return new UnavailableError("Could not reach the release host.");
            }

            if ((int)response.StatusCode is 301 or 302 or 303 or 307 or 308)
            {
                Uri? next = null;
                var valid = redirects < MaxRedirects &&
                    response.Headers.NonValidated.TryGetValues("Location", out var locations) &&
                    locations.Count == 1 &&
                    TryRedirect(target, locations.First(), out next);
                response.Dispose();
                if (!valid || next is null)
                {
                    return new SecurityViolationError("The release download redirect is invalid or exceeds three hops.");
                }

                target = next;
                continue;
            }

            if (response.StatusCode != HttpStatusCode.OK)
            {
                var status = (int)response.StatusCode;
                response.Dispose();
                return new UnavailableError($"The release server returned HTTP {status}.");
            }

            return response;
        }
    }

    internal static bool IsAllowedUrl(Uri? uri)
    {
        if (uri is not { IsAbsoluteUri: true } || uri.Scheme != Uri.UriSchemeHttps || uri.Port == 0 ||
            uri.UserInfo.Length != 0 || uri.GetLeftPart(UriPartial.Authority).Contains('@') ||
            !uri.IsWellFormedOriginalString() || HasControls(uri.OriginalString))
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

            return uri.HostNameType == UriHostNameType.Dns && host.Length > 0 &&
                !IsDomain(host, "localhost") && !IsDomain(host, "local") &&
                !IsDomain(host, "internal") && !IsDomain(host, "home.arpa");
        }
        catch (UriFormatException)
        {
            return false;
        }
    }

    internal static bool IsBlockedIpAddress(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (ip.AddressFamily == AddressFamily.InterNetworkV6 && (ip.ScopeId != 0 || !GlobalUnicast.Contains(ip)))
        {
            return true;
        }

        foreach (var prefix in ip.AddressFamily == AddressFamily.InterNetwork ? BlockedIpv4 : BlockedIpv6)
        {
            if (prefix.Contains(ip)) return true;
        }

        return false;
    }

    internal static SocketsHttpHandler CreateSsrfHandler() => new()
    {
        AllowAutoRedirect = false,
        UseProxy = false,
        UseCookies = false,
        ActivityHeadersPropagator = null,
        MaxResponseHeadersLength = 16,
        MaxResponseDrainSize = 0,
        PooledConnectionLifetime = TimeSpan.Zero,
        ConnectCallback = async (context, token) =>
        {
            var endpoint = context.DnsEndPoint;
            var addresses = await Dns.GetHostAddressesAsync(endpoint.Host, token);
            // SECURITY INVARIANT: INV-OUTBOUND-SSRF-GUARD. Reject mixed answers and connect only to verified IPs.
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

    private static bool TryRedirect(Uri current, string location, [NotNullWhen(true)] out Uri? next)
    {
        next = null;
        if (string.IsNullOrWhiteSpace(location) || HasControls(location)) return false;
        return Uri.TryCreate(current, location, out next);
    }

    private static bool HasControls(string text)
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

    private static bool IsDomain(string host, string domain) =>
        host.Equals(domain, StringComparison.OrdinalIgnoreCase) ||
        host.EndsWith("." + domain, StringComparison.OrdinalIgnoreCase);

    private sealed class BlockedAddressException : IOException;
}
