using System.Collections.Frozen;
using System.Security.Cryptography;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Internal.Engine;

namespace SwitchBoard.Network.Http;

/// <summary>Downloads an asset into memory and releases its bytes only after verifying the supplied pin.</summary>
public sealed class BoundedHttpsAssetFetcher : IExternalAssetFetcher, IDisposable
{
    private const int MaxAssetBytes = 100 * 1024 * 1024;
    private const int ChunkBytes = 16 * 1024;
    private const int MaxRedirects = 3;

    private readonly HttpClient _client;
    private readonly TimeSpan _timeout;
    private readonly Func<CancellationToken, ValueTask<Result<IReadOnlySet<GeodataKind>>>>? _geodataStatus;

    public BoundedHttpsAssetFetcher(
        TimeSpan? timeout = null,
        Func<CancellationToken, ValueTask<Result<IReadOnlySet<GeodataKind>>>>? geodataStatus = null)
        : this(OutboundAddressPolicy.CreateHandler(), timeout, geodataStatus)
    {
    }

    internal BoundedHttpsAssetFetcher(
        HttpMessageHandler handler,
        TimeSpan? timeout = null,
        Func<CancellationToken, ValueTask<Result<IReadOnlySet<GeodataKind>>>>? geodataStatus = null)
    {
        _timeout = timeout ?? TimeSpan.FromSeconds(30);
        if (_timeout.TotalMilliseconds is <= 0 or > uint.MaxValue - 1)
        {
            throw new ArgumentOutOfRangeException(nameof(timeout));
        }

        _client = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
        _geodataStatus = geodataStatus;
    }

    public ValueTask<Result<IReadOnlySet<GeodataKind>>> GetInstalledGeodataAsync(CancellationToken cancellationToken = default) =>
        _geodataStatus?.Invoke(cancellationToken)
        ?? ValueTask.FromResult(Result.Success<IReadOnlySet<GeodataKind>>(FrozenSet<GeodataKind>.Empty));

    public async ValueTask<Result<byte[]>> FetchVerifiedAssetAsync(
        Uri sourceUri,
        string expectedSha256Hex,
        long maxBytes,
        CancellationToken cancellationToken = default)
    {
        if (expectedSha256Hex is not { Length: 64 } || !expectedSha256Hex.All(char.IsAsciiHexDigitLower))
        {
            return new InvalidValueError("The asset requires a SHA-256 pin of 64 lowercase hexadecimal digits.");
        }

        if (maxBytes is < 1 or > MaxAssetBytes)
        {
            return new InvalidValueError("The asset limit must be between 1 byte and 100 MiB.");
        }

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(_timeout);
        try
        {
            var target = sourceUri;
            for (var redirects = 0; ; redirects++)
            {
                deadline.Token.ThrowIfCancellationRequested();
                if (!OutboundAddressPolicy.IsAllowed(target))
                {
                    return new SecurityViolationError("The asset address is not permitted.");
                }

                using var response = await _client.GetAsync(target, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
                if ((int)response.StatusCode is 301 or 302 or 303 or 307 or 308)
                {
                    if (redirects == MaxRedirects)
                    {
                        return new SecurityViolationError("The asset exceeded the redirect limit.");
                    }

                    var next = RedirectTarget(response, target);
                    if (next is null)
                    {
                        return new ProtocolViolationError("The asset redirect lacks a valid destination.");
                    }

                    target = next;
                    continue;
                }

                if (!response.IsSuccessStatusCode)
                {
                    return new UnavailableError("The asset server returned an unsuccessful status.");
                }

                return await ReadVerifiedAsync(response.Content, expectedSha256Hex, (int)maxBytes, deadline.Token);
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new TimeoutError("The asset download timed out.");
        }
        catch (HttpRequestException ex) when (ex.GetBaseException() is OutboundAddressPolicy.BlockedAddressException)
        {
            return new SecurityViolationError("The asset host resolved to a prohibited address.");
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException)
        {
            return new UnavailableError("The asset download failed.");
        }
    }

    private static Uri? RedirectTarget(HttpResponseMessage response, Uri current)
    {
        if (!response.Headers.NonValidated.TryGetValues("Location", out var locations) || locations.Count != 1)
        {
            return null;
        }

        // Check the raw value before relative resolution can erase controls in a discarded path segment.
        var location = locations.First();
        return !string.IsNullOrWhiteSpace(location) && !OutboundAddressPolicy.HasControls(location)
            && Uri.TryCreate(current, location, out var target) ? target : null;
    }

    private static async ValueTask<Result<byte[]>> ReadVerifiedAsync(
        HttpContent content,
        string expectedSha256Hex,
        int maxBytes,
        CancellationToken token)
    {
        var length = content.Headers.ContentLength;
        if (length > maxBytes)
        {
            return new SecurityViolationError("The asset exceeds the byte limit.");
        }

        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var body = await content.ReadAsStreamAsync(token);
        using var output = new MemoryStream((int)Math.Min(length ?? 0, ChunkBytes));
        var buffer = new byte[ChunkBytes];
        while (true)
        {
            token.ThrowIfCancellationRequested();
            var remaining = maxBytes - (int)output.Length;
            var read = await body.ReadAsync(buffer.AsMemory(0, Math.Min(ChunkBytes, remaining + 1)), token);
            if (read == 0)
            {
                break;
            }

            if (read > remaining)
            {
                return new SecurityViolationError("The asset exceeds the byte limit.");
            }

            if (output.Length + read > length)
            {
                return new ProtocolViolationError("The asset exceeds its declared length.");
            }

            // Grow only as bytes arrive, and cap the final allocation even for chunked responses.
            if (output.Length + read > output.Capacity)
            {
                var capacity = Math.Max((int)output.Length + read, Math.Max(ChunkBytes, output.Capacity * 2));
                output.Capacity = Math.Min(capacity, (int)(length ?? maxBytes));
            }

            hash.AppendData(buffer, 0, read);
            output.Write(buffer, 0, read);
        }

        token.ThrowIfCancellationRequested();
        if (output.Length < length)
        {
            return new ProtocolViolationError("The asset ended before its declared length.");
        }

        if (!CryptographicOperations.FixedTimeEquals(hash.GetHashAndReset(), Convert.FromHexString(expectedSha256Hex)))
        {
            return new SecurityViolationError("The asset does not match its SHA-256 pin.");
        }

        var bytes = output.Length == output.Capacity ? output.GetBuffer() : output.ToArray();
        token.ThrowIfCancellationRequested();
        return bytes;
    }

    public void Dispose() => _client.Dispose();
}
