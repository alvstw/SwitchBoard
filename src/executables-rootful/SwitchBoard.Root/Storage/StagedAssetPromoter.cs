using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Mihomo;
using SwitchBoard.Root.Ipc;
using SwitchBoard.Root.Layout;
using SwitchBoard.Root.MacOS.Native;

namespace SwitchBoard.Root.Storage;

/// <summary>
/// Cryptographically binds an installed geodata file in engine/geodata/ to the exact pinned engine binary
/// digest that accepted it inside the offline zero-network sandbox-exec verifier.
/// </summary>
public sealed record GeodataVerificationRecord(
    int SchemaVersion,
    GeodataKind Kind,
    string AssetSha256Hex,
    string EngineSha256Hex);

public sealed class StagedAssetPromoter(RootLayout layout, RootFilesystem files, uint? serviceUid = null)
{
    private const int GeodataLimit = MihomoGeodataCatalog.MaxAssetBytes;
    private const int ProviderLimit = 16 * 1024 * 1024;

    private static string? FileName(GeodataKind kind) => MihomoGeodataCatalog.Find(kind)?.StoredFileName;

    public static string VerificationReceiptPath(RootLayout layout, MihomoGeodataAsset asset) =>
        layout.EngineGeodataDir + "/" + asset.StoredFileName + ".verified.json";

    public static bool HasValidVerificationReceipt(
        RootLayout layout,
        RootFilesystem files,
        MihomoGeodataAsset asset,
        string assetSha256Hex,
        string engineSha256Hex)
    {
        try
        {
            var receipt = files.Read(VerificationReceiptPath(layout, asset), RootJsonContext.Default.GeodataVerificationRecord);
            return receipt is { SchemaVersion: 1 }
                && receipt.Kind == asset.Kind
                && string.Equals(receipt.AssetSha256Hex, assetSha256Hex, StringComparison.Ordinal)
                && string.Equals(receipt.EngineSha256Hex, engineSha256Hex, StringComparison.Ordinal);
        }
        catch (Exception ex) when (PrivateFiles.IsStorageFailure(ex))
        {
            return false;
        }
    }

    public static void WriteVerificationReceipt(
        RootLayout layout,
        RootFilesystem files,
        MihomoGeodataAsset asset,
        string assetSha256Hex,
        string engineSha256Hex) =>
        files.Write(
            VerificationReceiptPath(layout, asset),
            new GeodataVerificationRecord(1, asset.Kind, assetSha256Hex, engineSha256Hex),
            RootJsonContext.Default.GeodataVerificationRecord);

    public UnitResult InstallGeodata(GeodataKind kind, string stagedSourcePath, string expectedSha256Hex) =>
        FileName(kind) is { } name
            ? Promote(layout.EngineGeodataDir, name, stagedSourcePath, expectedSha256Hex, GeodataLimit, geodataKind: kind)
            : new InvalidValueError("Unsupported geodata kind.");

    public async ValueTask<UnitResult> InstallGeodataAsync(
        GeodataKind kind,
        string stagedSourcePath,
        string expectedSha256Hex,
        Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask<Result<string?>>>? offlineVerify = null,
        CancellationToken ct = default)
    {
        if (FileName(kind) is not { } name)
        {
            return new InvalidValueError("Unsupported geodata kind.");
        }

        if (!PrivateFiles.IsDigest(expectedSha256Hex))
        {
            return new InvalidValueError("Expected a lowercase SHA-256 digest.");
        }

        try
        {
            var bytes = StagedSource.Read(layout, files, stagedSourcePath, GeodataLimit, serviceUid);
            if (bytes.Length == 0 || PrivateFiles.Digest(bytes) != expectedSha256Hex)
            {
                return new SecurityViolationError("Staged asset is empty or its digest does not match.");
            }

            var integrity = MihomoGeodataCatalog.VerifyGeodataIntegrity(kind, bytes);
            if (integrity.IsFailure)
            {
                return integrity.Error;
            }

            string? verifiedEngineSha256 = null;
            if (offlineVerify is not null)
            {
                var verified = await offlineVerify(bytes, ct);
                if (verified.IsFailure)
                {
                    return verified.Error;
                }

                verifiedEngineSha256 = verified.Value;
            }

            return CommitPromotedBytes(layout.EngineGeodataDir, name, bytes, GeodataLimit,
                geodataKind: kind, verifiedEngineSha256: verifiedEngineSha256);
        }
        catch (Exception ex) when (PrivateFiles.IsStorageFailure(ex))
        {
            return new UnavailableError("Staged asset could not be read or promoted safely.");
        }
    }

    public GeodataStatusResponse GetGeodataStatus()
    {
        var entries = new List<GeodataStatusEntry>();
        foreach (var kind in Enum.GetValues<GeodataKind>())
        {
            var path = layout.EngineGeodataDir + "/" + FileName(kind);
            if (files.TryHashRegularFileBounded(path, GeodataLimit, out var size, out var digest))
            {
                entries.Add(new(kind, size, digest));
            }
        }

        return new(entries);
    }

    // SECURITY INVARIANT: INV-NO-PRIV-DOWNLOADS & INV-ROOT-CLOSED-CONFIG
    // A provider cannot occupy another provider's backup, choose a directory, or smuggle non-whitelisted YAML/proxy keys.
    public UnitResult InstallProvider(string providerKind, string fileName, string stagedSourcePath, string expectedSha256Hex) =>
        InstallProviderAsync(providerKind, fileName, stagedSourcePath, expectedSha256Hex).AsTask().GetAwaiter().GetResult();

    public async ValueTask<UnitResult> InstallProviderAsync(
        string providerKind,
        string fileName,
        string stagedSourcePath,
        string expectedSha256Hex,
        long? authoritativeActiveRevision = null,
        Func<GeodataKind, ReadOnlyMemory<byte>, CancellationToken, ValueTask<Result<string?>>>? offlineVerifyGeodata = null,
        Func<Result<string?>>? resolveCurrentEngineDigest = null,
        CancellationToken ct = default)
    {
        if (providerKind is not ("proxy" or "rule") || fileName is not { Length: >= 1 and <= 128 } ||
            !char.IsAsciiLetterOrDigit(fileName[0]) || fileName.Contains("..", StringComparison.Ordinal) ||
            fileName.EndsWith(".prev", StringComparison.Ordinal) ||
            fileName.Any(c => !char.IsAsciiLetterLower(c) && !char.IsAsciiDigit(c) && c is not ('.' or '-' or '_')))
        {
            return new InvalidValueError("Invalid provider kind or basename.");
        }

        // SECURITY INVARIANT: INV-ROOT-CLOSED-CONFIG (ADR-017 2A)
        // Binary .mrs rule providers remain suspended until bounded Zstd + MRS validation exists.
        var validExtension = providerKind == "proxy"
            ? fileName.EndsWith(".yaml", StringComparison.Ordinal)
            : fileName.EndsWith(".yaml", StringComparison.Ordinal)
              || fileName.EndsWith(".txt", StringComparison.Ordinal);
        if (!validExtension)
        {
            return new InvalidValueError("Unsupported provider file extension.");
        }

        if (!PrivateFiles.IsDigest(expectedSha256Hex))
        {
            return new InvalidValueError("Expected a lowercase SHA-256 digest.");
        }

        try
        {
            var bytes = StagedSource.Read(layout, files, stagedSourcePath, ProviderLimit, serviceUid);
            if (bytes.Length == 0 || PrivateFiles.Digest(bytes) != expectedSha256Hex)
            {
                return new SecurityViolationError("Staged asset is empty or its digest does not match.");
            }

            var verified = MihomoConfigVerifier.VerifyProviderPayload(providerKind, fileName, bytes, ProviderLimit);
            if (verified.IsFailure)
            {
                return verified.Error;
            }

            if (string.Equals(providerKind, "rule", StringComparison.Ordinal))
            {
                var depsCheck = await VerifyRuleProviderGeodataDependenciesAsync(
                    fileName, bytes, authoritativeActiveRevision, offlineVerifyGeodata, resolveCurrentEngineDigest, ct);
                if (depsCheck.IsFailure)
                {
                    return depsCheck.Error;
                }
            }

            var directory = providerKind == "proxy" ? layout.ProxyProvidersDir : layout.RuleProvidersDir;
            return CommitPromotedBytes(directory, fileName, bytes, ProviderLimit, geodataKind: null, verifiedEngineSha256: null);
        }
        catch (Exception ex) when (PrivateFiles.IsStorageFailure(ex))
        {
            return new UnavailableError("Staged asset could not be read or promoted safely.");
        }
    }

    private UnitResult Promote(string directory, string name, string source, string digest, int limit,
        string? providerKind = null, GeodataKind? geodataKind = null)
    {
        if (!PrivateFiles.IsDigest(digest))
        {
            return new InvalidValueError("Expected a lowercase SHA-256 digest.");
        }

        try
        {
            var bytes = StagedSource.Read(layout, files, source, limit, serviceUid);
            if (bytes.Length == 0 || PrivateFiles.Digest(bytes) != digest)
            {
                return new SecurityViolationError("Staged asset is empty or its digest does not match.");
            }

            if (geodataKind is { } kind)
            {
                var integrity = MihomoGeodataCatalog.VerifyGeodataIntegrity(kind, bytes);
                if (integrity.IsFailure)
                {
                    return integrity.Error;
                }
            }

            if (providerKind is not null)
            {
                var verified = MihomoConfigVerifier.VerifyProviderPayload(providerKind, name, bytes, limit);
                if (verified.IsFailure)
                {
                    return verified.Error;
                }

                if (string.Equals(providerKind, "rule", StringComparison.Ordinal))
                {
                    var depsCheck = VerifyRuleProviderGeodataDependenciesAsync(name, bytes, null, null, null, CancellationToken.None)
                        .AsTask().GetAwaiter().GetResult();
                    if (depsCheck.IsFailure)
                    {
                        return depsCheck.Error;
                    }
                }
            }

            return CommitPromotedBytes(directory, name, bytes, limit, geodataKind, verifiedEngineSha256: null);
        }
        catch (Exception ex) when (PrivateFiles.IsStorageFailure(ex))
        {
            return new UnavailableError("Staged asset could not be read or promoted safely.");
        }
    }

    private UnitResult CommitPromotedBytes(
        string directory,
        string name,
        byte[] bytes,
        int limit,
        GeodataKind? geodataKind,
        string? verifiedEngineSha256)
    {
        files.EnsureDirectory(directory);
        var path = directory + "/" + name;
        if (files.Exists(path))
        {
            files.PlaceFileAtomically(path + ".prev", files.ReadFileBounded(path, limit));
        }
        else if (limit == ProviderLimit)
        {
            var cap = directory == layout.ProxyProvidersDir ? NetworkLimits.MaxProxyProviders : NetworkLimits.MaxRuleProviders;
            if (Directory.EnumerateFiles(directory).Where(p => !p.EndsWith(".prev", StringComparison.Ordinal)).Take(cap).Count() >= cap)
            {
                return new ConflictError("Provider file limit reached.");
            }
        }

        // PlaceFileAtomically syncs and compares the entire installed file to this verified snapshot.
        files.PlaceFileAtomically(path, bytes);

        // SECURITY INVARIANT: INV-NO-PRIV-DOWNLOADS
        // Mirror promoted geodata into the live engine home (-d) immediately and record its engine-bound
        // verification receipt (or clear any stale receipt when unverified) so subsequent materialization
        // cannot serve unverified or tampered bytes to the running engine.
        if (geodataKind is { } promotedKind && MihomoGeodataCatalog.Find(promotedKind) is { } assetInfo)
        {
            if (verifiedEngineSha256 is not null)
            {
                WriteVerificationReceipt(layout, files, assetInfo, PrivateFiles.Digest(bytes), verifiedEngineSha256);
            }
            else
            {
                files.DeleteFileNoFollow(VerificationReceiptPath(layout, assetInfo));
            }

            files.EnsureDirectory(layout.EngineHomeDir);
            files.PlaceFileAtomically(layout.EngineHomeDir + "/" + assetInfo.EngineFileName, bytes);
        }

        return UnitResult.Success();
    }

    // SECURITY INVARIANT: INV-NO-PRIV-DOWNLOADS
    // Refuse promoting any classical rule provider whose GEOIP/GEOSITE/IP-ASN rules reference geodata that is
    // not already materialized, structurally verified, and bound to the pinned engine's offline verification
    // for the authoritative active revision's geodata-mode.
    private async ValueTask<UnitResult> VerifyRuleProviderGeodataDependenciesAsync(
        string fileName,
        byte[] payload,
        long? authoritativeActiveRevision,
        Func<GeodataKind, ReadOnlyMemory<byte>, CancellationToken, ValueTask<Result<string?>>>? offlineVerifyGeodata,
        Func<Result<string?>>? resolveCurrentEngineDigest,
        CancellationToken ct)
    {
        var activeModeResult = TryReadActiveGeodataMode(authoritativeActiveRevision);
        if (activeModeResult.IsFailure)
        {
            return activeModeResult.Error;
        }

        var activeGeodataMode = activeModeResult.Value;
        var required = MihomoGeodataCatalog.RequiredAssetsForRuleProvider(fileName, payload, activeGeodataMode ?? false);
        if (required.Count == 0)
        {
            return UnitResult.Success();
        }

        foreach (var asset in required)
        {
            if (activeGeodataMode is null && asset.Kind == GeodataKind.CountryMmdb)
            {
                // Confirmed initial bootstrap (no active revision exists): accept either verified CountryMmdb or GeoIp.
                if (await EnsureVerifiedInstalledAndMaterializedAsync(
                        GeodataKind.CountryMmdb, offlineVerifyGeodata, resolveCurrentEngineDigest, ct)
                    || await EnsureVerifiedInstalledAndMaterializedAsync(
                        GeodataKind.GeoIp, offlineVerifyGeodata, resolveCurrentEngineDigest, ct))
                {
                    continue;
                }

                return new BusinessRuleError("Rule provider requires verified CountryMmdb or GeoIp geodata to be installed first.");
            }

            if (!await EnsureVerifiedInstalledAndMaterializedAsync(
                    asset.Kind, offlineVerifyGeodata, resolveCurrentEngineDigest, ct))
            {
                return new BusinessRuleError($"Rule provider requires verified {asset.Kind} geodata to be installed first.");
            }
        }

        return UnitResult.Success();
    }

    private Result<bool?> TryReadActiveGeodataMode(long? authoritativeActiveRevision)
    {
        try
        {
            var outcome = new RevisionStore(layout, files).ReadOutcome();
            var target = files.ReadLink(layout.ActiveConfigPath);

            if (outcome is { LastOutcome: "Pending" })
            {
                return new SecurityViolationError("Active revision transition is pending.");
            }

            long expectedRevision;
            if (authoritativeActiveRevision is { } expected)
            {
                if (expected == 0)
                {
                    if (outcome is { ActiveRevision: > 0 } || target is not null)
                    {
                        return new SecurityViolationError("Active revision pointer disagrees with uncommitted revision state.");
                    }

                    return Result.Success<bool?>(null);
                }

                if (outcome is not { ActiveRevision: var saved } || saved != expected)
                {
                    return new SecurityViolationError("Durable revision outcome disagrees with authoritative active revision.");
                }

                expectedRevision = expected;
            }
            else if (outcome is { ActiveRevision: var savedRevision })
            {
                if (savedRevision == 0)
                {
                    if (target is not null)
                    {
                        return new SecurityViolationError("Active revision pointer exists without a committed revision.");
                    }

                    return Result.Success<bool?>(null);
                }

                expectedRevision = savedRevision;
            }
            else
            {
                if (target is null)
                {
                    return Result.Success<bool?>(null);
                }

                return new SecurityViolationError("Active revision pointer exists without a durable revision outcome.");
            }

            if (expectedRevision <= 0 || target != RootLayout.PhysicalPath(layout.RevisionConfigPath(expectedRevision)))
            {
                return new SecurityViolationError("Active revision pointer does not match the authoritative active revision.");
            }

            var bytes = new RevisionStore(layout, files).ReadVerified(expectedRevision);
            return Result.Success<bool?>(MihomoGeodataCatalog.IsGeodataModeEnabled(System.Text.Encoding.UTF8.GetString(bytes)));
        }
        catch (Exception ex) when (PrivateFiles.IsStorageFailure(ex))
        {
            return new SecurityViolationError("Active revision could not be verified to determine geodata mode.");
        }
    }

    private async ValueTask<bool> EnsureVerifiedInstalledAndMaterializedAsync(
        GeodataKind kind,
        Func<GeodataKind, ReadOnlyMemory<byte>, CancellationToken, ValueTask<Result<string?>>>? offlineVerifyGeodata,
        Func<Result<string?>>? resolveCurrentEngineDigest,
        CancellationToken ct)
    {
        if (MihomoGeodataCatalog.Find(kind) is not { } asset)
        {
            return false;
        }

        var path = layout.EngineGeodataDir + "/" + asset.StoredFileName;
        var homePath = layout.EngineHomeDir + "/" + asset.EngineFileName;
        var receiptPath = VerificationReceiptPath(layout, asset);

        void PurgeMaterialized()
        {
            try
            {
                files.DeleteFileNoFollow(homePath);
            }
            catch (Exception ex) when (PrivateFiles.IsStorageFailure(ex))
            {
            }

            try
            {
                files.DeleteFileNoFollow(receiptPath);
            }
            catch (Exception ex) when (PrivateFiles.IsStorageFailure(ex))
            {
            }
        }

        try
        {
            if (!files.Exists(path))
            {
                PurgeMaterialized();
                return false;
            }

            var bytes = files.ReadFileBounded(path, GeodataLimit);
            if (MihomoGeodataCatalog.VerifyGeodataIntegrity(kind, bytes).IsFailure)
            {
                PurgeMaterialized();
                return false;
            }

            if (resolveCurrentEngineDigest is not null)
            {
                var engineResult = resolveCurrentEngineDigest();
                if (engineResult.IsFailure)
                {
                    PurgeMaterialized();
                    return false;
                }

                if (engineResult.Value is { } engineDigest)
                {
                    var assetDigest = PrivateFiles.Digest(bytes);
                    if (!HasValidVerificationReceipt(layout, files, asset, assetDigest, engineDigest))
                    {
                        // SECURITY INVARIANT: INV-NO-PRIV-DOWNLOADS
                        // Purge any stale/unverified home copy and receipt before offline recheck so cancellation
                        // mid-validation can never leave an unverified asset in engine/home/.
                        PurgeMaterialized();
                        if (offlineVerifyGeodata is null)
                        {
                            return false;
                        }

                        var recheck = await offlineVerifyGeodata(kind, bytes, ct);
                        ct.ThrowIfCancellationRequested();
                        if (recheck.IsFailure || !string.Equals(recheck.Value, engineDigest, StringComparison.Ordinal))
                        {
                            return false;
                        }

                        WriteVerificationReceipt(layout, files, asset, assetDigest, engineDigest);
                    }
                }
            }

            // Guarantee the live engine home (-d) holds these exact verified bytes before promoting the provider.
            files.EnsureDirectory(layout.EngineHomeDir);
            if (!files.VerifyRegularFile(homePath) || !bytes.AsSpan().SequenceEqual(files.ReadFileBounded(homePath, GeodataLimit)))
            {
                files.PlaceFileAtomically(homePath, bytes);
            }

            return true;
        }
        catch (Exception ex) when (PrivateFiles.IsStorageFailure(ex))
        {
            PurgeMaterialized();
            return false;
        }
    }
}
