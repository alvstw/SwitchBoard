using System.Net;
using System.Net.Sockets;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Connectivity;

namespace SwitchBoard.Network.Http;

/// <summary>
/// Local DNS pre-resolution validator for single-exit delay probe URLs (ADR-017 4B).
/// Rejects hostnames whose local DNS answer includes any non-public IPv4/IPv6 address or fails resolution.
/// </summary>
public sealed class DnsOutboundHostValidator(
    Func<string, CancellationToken, Task<IPAddress[]>>? resolve = null) : IOutboundHostValidator
{
    // SECURITY INVARIANT: INV-OUTBOUND-SSRF-GUARD
    // Pre-resolve delay-test hostnames in unprivileged Daemon and refuse any private, loopback, link-local,
    // CGNAT, ULA, or unresolvable DNS answer before asking Root to invoke mihomo's single-exit delay endpoint.
    public async ValueTask<UnitResult> ValidatePublicHostAsync(Uri uri, CancellationToken cancellationToken = default)
    {
        if (!OutboundUrlPolicy.IsAllowed(uri))
        {
            return new InvalidValueError("Delay probe URL must be a public HTTPS URL.");
        }

        if (uri.HostNameType is UriHostNameType.IPv4 or UriHostNameType.IPv6)
        {
            return UnitResult.Success();
        }

        IPAddress[] addresses;
        try
        {
            addresses = resolve is null
                ? await Dns.GetHostAddressesAsync(uri.DnsSafeHost, cancellationToken)
                : await resolve(uri.DnsSafeHost, cancellationToken);
        }
        catch (Exception ex) when (ex is SocketException or ArgumentException)
        {
            return new SecurityViolationError("Delay probe hostname could not be resolved to a public address.");
        }

        if (addresses.Length == 0 || addresses.Any(OutboundUrlPolicy.IsBlockedIpAddress))
        {
            return new SecurityViolationError("Delay probe hostname resolved to a disallowed non-public address.");
        }

        return UnitResult.Success();
    }
}

/// <summary>Admission rules shared by unprivileged downloads and direct HTTPS probes.</summary>
public static class OutboundAddressPolicy
{
    public static bool IsBlockedIpAddress(IPAddress ip) => OutboundUrlPolicy.IsBlockedIpAddress(ip);

    // SECURITY INVARIANT: INV-OUTBOUND-SSRF-GUARD
    public static bool IsAllowed(Uri? uri) => OutboundUrlPolicy.IsAllowed(uri);

    internal static bool HasControls(string text) => OutboundUrlPolicy.HasControls(text);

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
