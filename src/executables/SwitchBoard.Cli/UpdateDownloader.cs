using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using SwitchBoard.Kernel;
using SwitchBoard.Release;
using static SwitchBoard.Cli.CliDarwinNative;

namespace SwitchBoard.Cli;

internal sealed record UpgradeTarget(
    ReleaseVersion InstalledVersion,
    ReleaseChannel? SubscribedChannel,
    UpdateMode ConfiguredMode);

internal abstract record PreparedUpgrade
{
    private PreparedUpgrade() { }

    internal sealed record UpToDate(string InstalledVersion, string TargetVersion, string Channel) : PreparedUpgrade;

    internal sealed record Ready(
        UpdateDownloadResultDto Download,
        string? InstalledVersion,
        bool ReusedCachedArchive,
        VerifiedArchiveIdentity Identity) : PreparedUpgrade;
}

internal sealed class UpdateDownloader
{
    private const UnixFileMode FileMode0600 = UnixFileMode.UserRead | UnixFileMode.UserWrite;

    private readonly Func<uint> _getEffectiveUid;
    private readonly string? _home;
    private readonly string _runtimeIdentifier;
    private readonly Result<ReleaseTrustRing> _trustRing;
    private readonly HttpMessageHandler? _customHandler;
    private readonly string? _requiredDownloadUrlPrefix;

    internal bool IsRoot => _getEffectiveUid() == 0;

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
        var prepared = await PrepareCoreAsync(
            channel, feedBaseUrl, outputDirectory, upgradeTarget: null, "switchboard update download", clock, ct);
        if (prepared.TryGetError(out var error))
        {
            return error;
        }

        return ((PreparedUpgrade.Ready)prepared.Value).Download;
    }

    internal Task<Result<PreparedUpgrade>> PrepareUpgradeAsync(
        ReleaseChannel channel,
        string feedBaseUrl,
        string? outputDirectory,
        UpgradeTarget? upgradeTarget,
        TimeProvider clock,
        CancellationToken ct) =>
        PrepareCoreAsync(channel, feedBaseUrl, outputDirectory, upgradeTarget, "switchboard upgrade", clock, ct);

    private async Task<Result<PreparedUpgrade>> PrepareCoreAsync(
        ReleaseChannel channel,
        string feedBaseUrl,
        string? outputDirectory,
        UpgradeTarget? upgradeTarget,
        string commandName,
        TimeProvider clock,
        CancellationToken ct)
    {
        if (_getEffectiveUid() == 0)
        {
            return new ForbiddenError($"Run {commandName} as your normal macOS user, not with sudo.");
        }

        var processUid = GetEffectiveUid();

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
        PinnedArchiveDirectory? pinnedDir = null;
        try
        {
            if (outputDirectory is not null || upgradeTarget is null)
            {
                var preDir = VerifiedArchiveCache.OpenOrCreateDirectory(outputDirectory, _home, processUid);
                if (preDir.TryGetError(out var preDirErr))
                {
                    return preDirErr;
                }

                pinnedDir = preDir.Value;
            }

            using var ownedHandler = _customHandler is null ? ReleaseHttpGuard.CreateSsrfHandler() : null;
            using var client = new HttpClient(_customHandler ?? ownedHandler!, disposeHandler: false)
            {
                Timeout = Timeout.InfiniteTimeSpan,
            };

            var channelPath = $"{normalizedFeed}/channels/{channel.ToString().ToLowerInvariant()}";
            ChannelManifest manifest;
            using (var metaTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(30), clock))
            using (var metaToken = CancellationTokenSource.CreateLinkedTokenSource(ct, metaTimeout.Token))
            {
                var jsonBytes = await FetchBoundedAsync(
                    client, new Uri(channelPath + ".json"), VerifiedArchiveCache.MaxManifestBytes, ct, metaToken.Token);
                if (jsonBytes.TryGetError(out var jsonErr)) return jsonErr;

                var sigBytes = await FetchBoundedAsync(
                    client, new Uri(channelPath + ".sig"), VerifiedArchiveCache.MaxSignatureBytes, ct, metaToken.Token);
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

            if (artifact.ZipSizeBytes is <= 0 or > BundleManifest.MaxArchiveDownloadBytes)
            {
                return new SecurityViolationError("The declared release archive size is out of bounds.");
            }

            if (upgradeTarget is { } target)
            {
                var eligibility = ReleaseChannelPolicy.ValidateUpgradeEligibility(
                    target.InstalledVersion,
                    manifest.Version,
                    manifest.OldestUpgradable,
                    target.SubscribedChannel ?? channel);
                if (eligibility.TryGetError(out var eligibilityErr))
                {
                    if (eligibilityErr is ForbiddenError)
                    {
                        return new ForbiddenError(
                            $"SwitchBoard {manifest.Version} is outside the installed update channel ({target.SubscribedChannel ?? channel}). " +
                            $"Change channels first with: sudo switchboard-installer update-policy set --channel {channel} --mode {target.ConfiguredMode}");
                    }

                    if (eligibilityErr is BusinessRuleError && manifest.Version <= target.InstalledVersion)
                    {
                        return new PreparedUpgrade.UpToDate(
                            target.InstalledVersion.ToString(),
                            manifest.Version.ToString(),
                            manifest.Channel.ToString());
                    }

                    return eligibilityErr;
                }
            }

            if (pinnedDir is null)
            {
                var opened = VerifiedArchiveCache.OpenOrCreateDirectory(outputDirectory, _home, processUid);
                if (opened.TryGetError(out var dirErr))
                {
                    return dirErr;
                }

                pinnedDir = opened.Value;
            }

            var finalPath = Path.Combine(pinnedDir.Path, artifact.ZipFileName);
            var cached = VerifiedArchiveCache.InspectCachedArchive(
                pinnedDir, artifact.ZipFileName, manifest, artifact, _trustRing.Value, processUid);
            if (cached.TryGetError(out var cacheErr))
            {
                return cacheErr;
            }

            if (cached.Value is { } cachedId)
            {
                return new PreparedUpgrade.Ready(
                    BuildResultDto(manifest, artifact, finalPath),
                    upgradeTarget?.InstalledVersion.ToString(),
                    ReusedCachedArchive: true,
                    cachedId);
            }

            var tempFileName = $".download-{Guid.NewGuid():N}.tmp";
            var tempPath = Path.Combine(pinnedDir.Path, tempFileName);
            var keepTemp = true;
            try
            {
                using var dlTimeout = new CancellationTokenSource(TimeSpan.FromMinutes(10), clock);
                using var dlToken = CancellationTokenSource.CreateLinkedTokenSource(ct, dlTimeout.Token);
                var downloaded = await StreamAndVerifyArchiveAsync(
                    client, manifest, artifact, tempPath, _trustRing.Value, ct, dlToken.Token);
                if (downloaded.TryGetError(out var dlErr))
                {
                    return dlErr;
                }

                var published = VerifiedArchiveCache.PublishVerifiedTempFile(pinnedDir, tempFileName, artifact.ZipFileName, processUid);
                if (published.TryGetError(out var publishErr))
                {
                    return publishErr;
                }

                keepTemp = false;
                return new PreparedUpgrade.Ready(
                    BuildResultDto(manifest, artifact, finalPath),
                    upgradeTarget?.InstalledVersion.ToString(),
                    ReusedCachedArchive: false,
                    downloaded.Value);
            }
            finally
            {
                if (keepTemp)
                {
                    VerifiedArchiveCache.DeleteTempFileQuietly(pinnedDir, tempFileName);
                }
            }
        }
        finally
        {
            pinnedDir?.Dispose();
        }
    }

    private static UpdateDownloadResultDto BuildResultDto(
        ChannelManifest manifest, ChannelArtifactRecord artifact, string finalPath) =>
        new(
            manifest.Version.ToString(),
            manifest.Channel.ToString(),
            artifact.Bundle.RuntimeIdentifier,
            finalPath,
            artifact.ZipSizeBytes,
            artifact.ZipSha256Hex,
            SanitizeNotes(manifest.ReleaseNotesSummary),
            $"sudo switchboard-installer upgrade '{finalPath.Replace("'", "'\\''", StringComparison.Ordinal)}'");

    private static async Task<Result<ReadOnlyMemory<byte>>> FetchBoundedAsync(
        HttpClient client, Uri target, int limit, CancellationToken callerCt, CancellationToken deadlineCt)
    {
        var reply = await ReleaseHttpGuard.SendFollowingCheckedRedirectsAsync(client, target, callerCt, deadlineCt);
        if (reply.TryGetError(out var error)) return error;

        using var response = reply.Value;
        var length = response.Content.Headers.ContentLength;
        if (length is < 0 || length > limit)
        {
            return new SecurityViolationError($"The release feed document exceeds {limit} bytes.");
        }

        try
        {
            using var body = await response.Content.ReadAsStreamAsync(deadlineCt);
            var bytes = new byte[(int)(length ?? limit) + 1];
            var count = await body.ReadAtLeastAsync(bytes, bytes.Length, throwOnEndOfStream: false, deadlineCt);
            if (count > limit || (length.HasValue && count != length))
            {
                return new SecurityViolationError("The release feed document exceeds its limit or has an inconsistent length.");
            }

            return new ReadOnlyMemory<byte>(bytes, 0, count);
        }
        catch (OperationCanceledException) when (!callerCt.IsCancellationRequested)
        {
            return new UnavailableError("The release feed download timed out.");
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException)
        {
            return new UnavailableError("The release feed document could not be read.");
        }
    }

    private static async Task<Result<VerifiedArchiveIdentity>> StreamAndVerifyArchiveAsync(
        HttpClient client,
        ChannelManifest manifest,
        ChannelArtifactRecord artifact,
        string tempPath,
        ReleaseTrustRing trustRing,
        CancellationToken callerCt,
        CancellationToken deadlineCt)
    {
        var reply = await ReleaseHttpGuard.SendFollowingCheckedRedirectsAsync(
            client, new Uri(artifact.DownloadUrl), callerCt, deadlineCt);
        if (reply.TryGetError(out var error)) return error;

        using var response = reply.Value;
        if (response.Content.Headers.ContentLength is { } contentLength && contentLength != artifact.ZipSizeBytes)
        {
            return new SecurityViolationError("The downloaded archive Content-Length does not match the signed manifest.");
        }

        try
        {
            using var body = await response.Content.ReadAsStreamAsync(deadlineCt);
            var streamOptions = new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.ReadWrite,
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
                var read = await body.ReadAsync(buffer, deadlineCt);
                if (read == 0) break;
                total += read;
                if (total > artifact.ZipSizeBytes)
                {
                    return new SecurityViolationError("The release archive exceeded its signed size.");
                }

                hasher.AppendData(buffer, 0, read);
                await output.WriteAsync(buffer.AsMemory(0, read), deadlineCt);
            }

            await output.FlushAsync(deadlineCt);
            File.SetUnixFileMode(output.SafeFileHandle, FileMode0600);
            if (total != artifact.ZipSizeBytes)
            {
                return new SecurityViolationError("The release archive ended early and does not match its signed size.");
            }

            var actualSha = Convert.ToHexStringLower(hasher.GetHashAndReset());
            if (!string.Equals(actualSha, artifact.ZipSha256Hex, StringComparison.Ordinal))
            {
                return new SecurityViolationError("The release archive SHA-256 digest does not match the signed manifest.");
            }

            // Validate the inner signed BundleManifest on the exclusive open handle before closing.
            output.Position = 0;
            var innerCheck = VerifiedArchiveCache.VerifyInnerBundleManifest(output, manifest, artifact, trustRing);
            if (innerCheck.TryGetError(out var innerErr))
            {
                return innerErr;
            }

            if (Fstat(output.SafeFileHandle, out var tempStat) != 0)
            {
                return new UnavailableError("Could not inspect the downloaded release archive.");
            }

            return new VerifiedArchiveIdentity(tempStat.Device, tempStat.Inode, tempStat.Size);
        }
        catch (OperationCanceledException) when (!callerCt.IsCancellationRequested)
        {
            return new UnavailableError("The release archive download timed out.");
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException)
        {
            return new UnavailableError("Could not download the release archive.");
        }
    }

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
}
