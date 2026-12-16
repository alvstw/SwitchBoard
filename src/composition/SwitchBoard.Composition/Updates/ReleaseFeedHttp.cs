using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Http;
using SwitchBoard.Release;

namespace SwitchBoard.Composition.Updates;

internal sealed class ReleaseFeedHttp(HttpMessageHandler? handler, TimeProvider clock) : IDisposable
{
    private const int MaxRedirects = 3;
    private const int MaxManifestBytes = 262_144;
    private const int MaxSignatureBytes = 4_096;
    private readonly HttpClient _client = new(handler ?? CreateHandler()) { Timeout = Timeout.InfiniteTimeSpan };

    internal async ValueTask<Result<ChannelManifest>> FetchAsync(string feedBaseUrl, ReleaseChannel channel,
        ReleaseTrustRing trustRing, CancellationToken cancellationToken)
    {
        var path = $"{feedBaseUrl}/channels/{channel.ToString().ToLowerInvariant()}";
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30), clock);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeout.Token);
        try
        {
            var manifest = await FetchDocumentAsync(new Uri(path + ".json"), MaxManifestBytes, deadline.Token);
            if (manifest.IsFailure)
            {
                return manifest.Error;
            }

            var signature = await FetchDocumentAsync(new Uri(path + ".sig"), MaxSignatureBytes, deadline.Token);
            if (signature.IsFailure)
            {
                return signature.Error;
            }

            deadline.Token.ThrowIfCancellationRequested();
            return ReleaseSignatureVerifier.VerifyChannelManifest(manifest.Value.Span, signature.Value.Span, trustRing);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new UnavailableError("The release feed check timed out.");
        }
        catch (HttpRequestException ex) when (ex.GetBaseException() is BlockedAddressException)
        {
            return new SecurityViolationError("The release feed resolved to a prohibited address.");
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException)
        {
            return new UnavailableError("The release feed could not be read.");
        }
    }

    private async ValueTask<Result<ReadOnlyMemory<byte>>> FetchDocumentAsync(Uri target, int limit, CancellationToken token)
    {
        for (var redirects = 0; ; redirects++)
        {
            token.ThrowIfCancellationRequested();
            // SECURITY INVARIANT: INV-OUTBOUND-SSRF-GUARD. Admit each hop before the handler sees it.
            if (!OutboundAddressPolicy.IsAllowed(target))
            {
                return new SecurityViolationError("The release feed address is not permitted.");
            }

            using var response = await _client.GetAsync(target, HttpCompletionOption.ResponseHeadersRead, token);
            if ((int)response.StatusCode is 301 or 302 or 303 or 307 or 308)
            {
                if (redirects == MaxRedirects ||
                    !response.Headers.NonValidated.TryGetValues("Location", out var locations) || locations.Count != 1 ||
                    !TryRedirect(target, locations.First(), out var next))
                {
                    return new SecurityViolationError("The release feed redirect is invalid or exceeds three hops.");
                }

                target = next;
                continue;
            }

            if (response.StatusCode != HttpStatusCode.OK)
            {
                return new UnavailableError($"The release feed returned HTTP {(int)response.StatusCode}.");
            }

            var length = response.Content.Headers.ContentLength;
            if (length > limit)
            {
                return new SecurityViolationError($"The release feed document exceeds {limit} bytes.");
            }

            using var body = await response.Content.ReadAsStreamAsync(token);
            var bytes = new byte[(int)(length ?? limit) + 1];
            var count = await body.ReadAtLeastAsync(bytes, bytes.Length, throwOnEndOfStream: false, token);
            if (count > limit || (length.HasValue && count != length))
            {
                return new SecurityViolationError("The release feed document exceeds its limit or has an inconsistent length.");
            }

            return new ReadOnlyMemory<byte>(bytes, 0, count);
        }
    }

    private static bool TryRedirect(Uri current, string location, [NotNullWhen(true)] out Uri? next)
    {
        next = null;
        // Check before relative URI resolution can discard a path segment.
        foreach (var rune in Uri.UnescapeDataString(location).EnumerateRunes())
        {
            if (Rune.GetUnicodeCategory(rune) is UnicodeCategory.Control or UnicodeCategory.Format
                or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator)
            {
                return false;
            }
        }

        return !string.IsNullOrWhiteSpace(location) && Uri.TryCreate(current, location, out next);
    }

    private static SocketsHttpHandler CreateHandler() => new()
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
            // SECURITY INVARIANT: INV-OUTBOUND-SSRF-GUARD. Refuse mixed answers and never resolve twice.
            if (addresses.Length == 0 || addresses.Any(OutboundAddressPolicy.IsBlockedIpAddress))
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

    private sealed class BlockedAddressException : IOException;

    public void Dispose() => _client.Dispose();
}
