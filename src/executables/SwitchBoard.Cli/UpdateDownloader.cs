using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using SwitchBoard.Kernel;
using SwitchBoard.Release;

namespace SwitchBoard.Cli;

internal sealed partial class UpdateDownloader
{
    private const int MaxRedirects = 3;
    private const int MaxManifestBytes = 262_144;
    private const int MaxSignatureBytes = 4_096;
    private const UnixFileMode DirMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
    private const UnixFileMode FileMode0600 = UnixFileMode.UserRead | UnixFileMode.UserWrite;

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

    private readonly Func<uint> _getEffectiveUid;
    private readonly string? _home;
    private readonly string _runtimeIdentifier;
    private readonly Result<ReleaseTrustRing> _trustRing;
    private readonly HttpMessageHandler? _customHandler;
    private readonly string? _requiredDownloadUrlPrefix;

    [LibraryImport("/usr/lib/libSystem.B.dylib", EntryPoint = "geteuid")]
    private static partial uint GetEffectiveUid();

    internal static UpdateDownloader ForCurrentUser() => new(
        GetEffectiveUid,
        Environment.GetEnvironmentVariable("HOME"),
        RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? "osx-arm64" : "osx-x64",
        PinnedReleaseTrust.CreateCompiledTrustRing(),
        customHandler: null,
        requiredDownloadUrlPrefix: PinnedReleaseTrust.DefaultDownloadUrlPrefix);

    internal UpdateDownloader(
        Func<uint> getEffectiveUid,
        string? home,
        string runtimeIdentifier,
        Result<ReleaseTrustRing> trustRing,
        HttpMessageHandler? customHandler,
        string? requiredDownloadUrlPrefix)
    {
        _getEffectiveUid = getEffectiveUid;
        _home = home;
        _runtimeIdentifier = runtimeIdentifier;
        _trustRing = trustRing;
        _customHandler = customHandler;
        _requiredDownloadUrlPrefix = requiredDownloadUrlPrefix;
    }

    // SECURITY INVARIANT: INV-SIGNED-RELEASES, INV-OUTBOUND-SSRF-GUARD.
    // Unprivileged download: authenticate signed channel manifest via pinned keys, enforce SSRF bounds
    // on every hop, verify exact archive SHA-256 and inner signed BundleManifest before exposing the file.
    internal async Task<Result<UpdateDownloadResultDto>> DownloadAsync(
        ReleaseChannel channel,
        string feedBaseUrl,
        string? outputDirectory,
        TimeProvider clock,
        CancellationToken ct)
    {
        if (_getEffectiveUid() == 0)
        {
            return new ForbiddenError("Run switchboard update download as your normal macOS user, not with sudo.");
        }

        if (_trustRing.TryGetError(out var trustError))
        {
            return trustError;
        }

        var policyCheck = UpdatePolicy.Create(channel, UpdateMode.DownloadAndNotify, clock.GetUtcNow(), feedBaseUrl);
        if (policyCheck.TryGetError(out var policyError))
        {
            return policyError;
        }

        var normalizedFeed = policyCheck.Value.FeedBaseUrl!;
        var destCheck = ResolveOutputDirectory(outputDirectory);
        if (destCheck.TryGetError(out var dirError))
        {
            return dirError;
        }

        var destDir = destCheck.Value;
        using var ownedHandler = _customHandler is null ? CreateSsrfHandler() : null;
        using var client = new HttpClient(_customHandler ?? ownedHandler!, disposeHandler: false)
        {
            Timeout = Timeout.InfiniteTimeSpan,
        };

        var channelPath = $"{normalizedFeed}/channels/{channel.ToString().ToLowerInvariant()}";
        ChannelManifest manifest;
        using (var metaTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(30), clock))
        using (var metaToken = CancellationTokenSource.CreateLinkedTokenSource(ct, metaTimeout.Token))
        {
            var jsonBytes = await FetchBoundedAsync(client, new Uri(channelPath + ".json"), MaxManifestBytes, metaToken.Token);
            if (jsonBytes.TryGetError(out var jsonErr)) return jsonErr;

            var sigBytes = await FetchBoundedAsync(client, new Uri(channelPath + ".sig"), MaxSignatureBytes, metaToken.Token);
            if (sigBytes.TryGetError(out var sigErr)) return sigErr;

            var verified = ReleaseSignatureVerifier.VerifyChannelManifest(jsonBytes.Value.Span, sigBytes.Value.Span, _trustRing.Value);
            if (verified.TryGetError(out var verifyErr)) return verifyErr;
            manifest = verified.Value;
        }

        if (manifest.ValidateFreshness(clock.GetUtcNow(), requiredDownloadUrlPrefix: _requiredDownloadUrlPrefix)
                .TryGetError(out var freshErr))
        {
            return freshErr;
        }

        if (!ReleaseChannelPolicy.Accepts(channel, manifest.Version))
        {
            return new SecurityViolationError("The signed channel manifest is not eligible for the requested release channel.");
        }

        if (!manifest.TryGetArtifact(_runtimeIdentifier, out var artifact))
        {
            return new NotFoundError($"No release archive for {_runtimeIdentifier} in {manifest.Version}.");
        }

        var tempPath = Path.Combine(destDir, $".download-{Guid.NewGuid():N}.tmp");
        try
        {
            using var dlTimeout = new CancellationTokenSource(TimeSpan.FromMinutes(10), clock);
            using var dlToken = CancellationTokenSource.CreateLinkedTokenSource(ct, dlTimeout.Token);
            var download = await StreamVerifiedArchiveAsync(
                client, new Uri(artifact.DownloadUrl), tempPath, artifact.ZipSizeBytes, artifact.ZipSha256Hex, dlToken.Token);
            if (download.TryGetError(out var dlErr))
            {
                return dlErr;
            }

            var innerCheck = VerifyInnerBundleManifest(tempPath, manifest, artifact, _trustRing.Value);
            if (innerCheck.TryGetError(out var innerErr))
            {
                return innerErr;
            }

            var finalPath = Path.Combine(destDir, artifact.ZipFileName);
            if (new FileInfo(finalPath).LinkTarget is not null)
            {
                return new SecurityViolationError("Refusing to overwrite a symlink at the archive destination.");
            }

            File.Move(tempPath, finalPath, overwrite: true);
            tempPath = null;

            return new UpdateDownloadResultDto(
                manifest.Version.ToString(),
                manifest.Channel.ToString(),
                artifact.Bundle.RuntimeIdentifier,
                finalPath,
                artifact.ZipSizeBytes,
                artifact.ZipSha256Hex,
                SanitizeNotes(manifest.ReleaseNotesSummary),
                $"sudo switchboard-installer upgrade '{finalPath.Replace("'", "'\\''", StringComparison.Ordinal)}'");
        }
        finally
        {
            if (tempPath is not null)
            {
                try { File.Delete(tempPath); }
                catch (IOException) { }
            }
        }
    }

    private Result<string> ResolveOutputDirectory(string? outputDirectory)
    {
        var isDefault = outputDirectory is null;
        string target;
        if (outputDirectory is not null)
        {
            if (!CliOutput.IsSingleLine(outputDirectory))
            {
                return new InvalidValueError("Output directory must be a single-line path.");
            }

            target = Path.TrimEndingDirectorySeparator(Path.GetFullPath(outputDirectory));
            if (target == "/")
            {
                return new InvalidValueError("Choose an output directory other than /.");
            }
        }
        else
        {
            if (_home is null || !CliOutput.IsSingleLine(_home) || !Path.IsPathFullyQualified(_home) ||
                Path.GetFullPath(_home) != _home || _home == "/")
            {
                return new InvalidValueError("Set HOME to the absolute path of your macOS home directory, or pass --output DIR.");
            }

            target = Path.Combine(_home, ".cache", "switchboard", "updates");
        }

        if (target.StartsWith("/tmp/", StringComparison.Ordinal) || target.StartsWith("/var/", StringComparison.Ordinal))
        {
            target = "/private" + target;
        }

        try
        {
            // Check every existing ancestor and the target leaf for symlinks (including dangling links)
            // before touching the filesystem, so switchboard-installer's O_NOFOLLOW_ANY will accept the path.
            var cursor = target;
            while (!string.IsNullOrEmpty(cursor) && cursor != "/")
            {
                if (new FileInfo(cursor).LinkTarget is not null)
                {
                    return new SecurityViolationError("Refusing to download into a path containing a symbolic link.");
                }

                cursor = Path.GetDirectoryName(cursor);
            }

            if (Directory.Exists(target))
            {
                var mode = File.GetUnixFileMode(target);
                if (isDefault)
                {
                    if (mode != DirMode)
                    {
                        File.SetUnixFileMode(target, DirMode);
                    }
                }
                else if ((mode & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) != 0)
                {
                    return new SecurityViolationError("Refusing to download into a group- or world-writable directory.");
                }
            }
            else
            {
                Directory.CreateDirectory(target, DirMode);
                File.SetUnixFileMode(target, DirMode);
            }

            return target;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new UnavailableError("Could not create or access the download directory.");
        }
    }

    private static async Task<Result<ReadOnlyMemory<byte>>> FetchBoundedAsync(
        HttpClient client, Uri target, int limit, CancellationToken ct)
    {
        var reply = await SendFollowingCheckedRedirectsAsync(client, target, ct);
        if (reply.TryGetError(out var error)) return error;

        using var response = reply.Value;
        var length = response.Content.Headers.ContentLength;
        if (length > limit)
        {
            return new SecurityViolationError($"The release feed document exceeds {limit} bytes.");
        }

        try
        {
            using var body = await response.Content.ReadAsStreamAsync(ct);
            var bytes = new byte[(int)(length ?? limit) + 1];
            var count = await body.ReadAtLeastAsync(bytes, bytes.Length, throwOnEndOfStream: false, ct);
            if (count > limit || (length.HasValue && count != length))
            {
                return new SecurityViolationError("The release feed document exceeds its limit or has an inconsistent length.");
            }

            return new ReadOnlyMemory<byte>(bytes, 0, count);
        }
        catch (OperationCanceledException)
        {
            return new UnavailableError("The release feed download timed out.");
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException)
        {
            return new UnavailableError("The release feed document could not be read.");
        }
    }

    private static async Task<UnitResult> StreamVerifiedArchiveAsync(
        HttpClient client, Uri target, string tempPath, long expectedSize, string expectedSha256Hex, CancellationToken ct)
    {
        if (expectedSize is <= 0 or > BundleManifest.MaxArchiveDownloadBytes)
        {
            return new SecurityViolationError("The declared release archive size is out of bounds.");
        }

        var reply = await SendFollowingCheckedRedirectsAsync(client, target, ct);
        if (reply.TryGetError(out var error)) return error;

        using var response = reply.Value;
        if (response.Content.Headers.ContentLength is { } contentLength && contentLength != expectedSize)
        {
            return new SecurityViolationError("The downloaded archive Content-Length does not match the signed manifest.");
        }

        try
        {
            using var body = await response.Content.ReadAsStreamAsync(ct);
            var streamOptions = new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                Share = FileShare.None,
                UnixCreateMode = FileMode0600,
                Options = FileOptions.Asynchronous,
            };
            await using var output = new FileStream(tempPath, streamOptions);
            using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            var buffer = new byte[64 * 1024];
            long total = 0;
            while (true)
            {
                var read = await body.ReadAsync(buffer, ct);
                if (read == 0) break;
                total += read;
                if (total > expectedSize)
                {
                    return new SecurityViolationError("The release archive exceeded its signed size.");
                }

                hasher.AppendData(buffer, 0, read);
                await output.WriteAsync(buffer.AsMemory(0, read), ct);
            }

            await output.FlushAsync(ct);
            File.SetUnixFileMode(output.SafeFileHandle, FileMode0600);
            if (total != expectedSize)
            {
                return new SecurityViolationError("The release archive ended early and does not match its signed size.");
            }

            var actualSha = Convert.ToHexStringLower(hasher.GetHashAndReset());
            if (!string.Equals(actualSha, expectedSha256Hex, StringComparison.Ordinal))
            {
                return new SecurityViolationError("The release archive SHA-256 digest does not match the signed manifest.");
            }

            return UnitResult.Success();
        }
        catch (OperationCanceledException)
        {
            return new UnavailableError("The release archive download timed out.");
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException)
        {
            return new UnavailableError("Could not download the release archive.");
        }
    }

    private static UnitResult VerifyInnerBundleManifest(
        string archivePath, ChannelManifest channelManifest, ChannelArtifactRecord channelArtifact, ReleaseTrustRing trustRing)
    {
        try
        {
            using var archive = ZipFile.OpenRead(archivePath);
            var fileEntries = new List<(string Name, ZipArchiveEntry Entry)>();
            foreach (var entry in archive.Entries)
            {
                var mode = (entry.ExternalAttributes >> 16) & 0xF000;
                if (mode == 0xA000)
                {
                    return new SecurityViolationError("The downloaded archive contains a forbidden symlink entry.");
                }

                if (entry.FullName.EndsWith('/')) continue;
                fileEntries.Add((entry.FullName, entry));
            }

            if (fileEntries.Count == 0)
            {
                return new SecurityViolationError("The downloaded archive is empty.");
            }

            string? sharedRoot = null;
            var firstSlash = fileEntries[0].Name.IndexOf('/');
            if (firstSlash > 0)
            {
                var candidate = fileEntries[0].Name[..(firstSlash + 1)];
                if (candidate.StartsWith("switchboard-", StringComparison.Ordinal) &&
                    candidate[..^1].All(static c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.') &&
                    fileEntries.All(item => item.Name.StartsWith(candidate, StringComparison.Ordinal)))
                {
                    sharedRoot = candidate;
                }
            }

            byte[]? innerJson = null;
            byte[]? innerSig = null;
            foreach (var (rawName, entry) in fileEntries)
            {
                var relative = sharedRoot is null ? rawName : rawName[sharedRoot.Length..];
                if (string.Equals(relative, BundleManifest.FileName, StringComparison.OrdinalIgnoreCase))
                {
                    if (innerJson is not null || relative != BundleManifest.FileName)
                    {
                        return new SecurityViolationError("The downloaded archive contains duplicate or invalid bundle manifests.");
                    }

                    innerJson = ReadZipEntryBounded(entry, MaxManifestBytes);
                    if (innerJson is null)
                    {
                        return new SecurityViolationError("The inner bundle manifest exceeds its size limit or is corrupt.");
                    }
                }
                else if (string.Equals(relative, BundleManifest.SignatureFileName, StringComparison.OrdinalIgnoreCase))
                {
                    if (innerSig is not null || relative != BundleManifest.SignatureFileName)
                    {
                        return new SecurityViolationError("The downloaded archive contains duplicate or invalid bundle signatures.");
                    }

                    innerSig = ReadZipEntryBounded(entry, MaxSignatureBytes);
                    if (innerSig is null)
                    {
                        return new SecurityViolationError("The inner bundle signature exceeds its size limit or is corrupt.");
                    }
                }
            }

            if (innerJson is null || innerSig is null)
            {
                return new SecurityViolationError("The downloaded archive is missing its signed inner bundle manifest.");
            }

            var verified = ReleaseSignatureVerifier.VerifyBundleManifest(innerJson, innerSig, trustRing);
            if (verified.TryGetError(out var error)) return error;

            var inner = verified.Value;
            if (inner.Version != channelManifest.Version ||
                inner.Channel != channelManifest.Channel ||
                inner.Artifact != channelArtifact.Bundle)
            {
                return new SecurityViolationError("The inner bundle manifest does not match the signed channel manifest.");
            }

            return UnitResult.Success();
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException)
        {
            return new SecurityViolationError("The downloaded file is not a valid release zip archive.");
        }
    }

    private static byte[]? ReadZipEntryBounded(ZipArchiveEntry entry, int maxBytes)
    {
        if (entry.Length is < 0 or > int.MaxValue || entry.Length > maxBytes)
        {
            return null;
        }

        using var stream = entry.Open();
        using var buffer = new MemoryStream((int)Math.Min(entry.Length, maxBytes));
        var chunk = new byte[8192];
        long total = 0;
        while (true)
        {
            var read = stream.Read(chunk, 0, chunk.Length);
            if (read == 0) break;
            total += read;
            if (total > maxBytes) return null;
            buffer.Write(chunk, 0, read);
        }

        return total == entry.Length ? buffer.ToArray() : null;
    }

    private static async Task<Result<HttpResponseMessage>> SendFollowingCheckedRedirectsAsync(
        HttpClient client, Uri target, CancellationToken ct)
    {
        for (var redirects = 0; ; redirects++)
        {
            ct.ThrowIfCancellationRequested();
            // SECURITY INVARIANT: INV-OUTBOUND-SSRF-GUARD. Admit every hop before the handler sees it.
            if (!IsAllowedUrl(target))
            {
                return new SecurityViolationError("The download URL is not permitted.");
            }

            HttpResponseMessage response;
            try
            {
                response = await client.GetAsync(target, HttpCompletionOption.ResponseHeadersRead, ct);
            }
            catch (OperationCanceledException)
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

    private static SocketsHttpHandler CreateSsrfHandler() => new()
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

    private static string? SanitizeNotes(string? notes)
    {
        if (notes is null) return null;
        const int limit = 2048;
        var text = new StringBuilder(Math.Min(notes.Length, limit));
        foreach (var rune in notes.EnumerateRunes())
        {
            if (text.Length + rune.Utf16SequenceLength > limit) break;
            if (Rune.GetUnicodeCategory(rune) is UnicodeCategory.Control or UnicodeCategory.Format
                or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator)
            {
                text.Append(' ');
            }
            else
            {
                text.Append(rune);
            }
        }

        var trimmed = text.ToString().Trim();
        return trimmed.Length == 0 ? null : trimmed;
    }

    private sealed class BlockedAddressException : IOException;
}
