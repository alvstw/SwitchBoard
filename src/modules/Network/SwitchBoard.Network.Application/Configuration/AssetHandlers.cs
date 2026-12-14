using System.Security.Cryptography;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Abstractions;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Domain.Configuration;
using SwitchBoard.Network.Internal.Configuration;
using SwitchBoard.Network.Internal.Engine;

namespace SwitchBoard.Network.Application.Configuration;

public sealed class AssetHandlers(
    INetworkConfigStore store,
    IMaterializedAssetRepository assets,
    IExternalAssetFetcher fetcher,
    IRootSupervisorGateway supervisor,
    TimeProvider clock,
    string stagingDirectory,
    Func<MaterializedAssetKind, string, RuleSetFormat, string> providerFileName,
    ILocalAssetFileOpener? localFileOpener = null,
    string? ownedInstallationRoot = null,
    Func<string, ReadOnlyMemory<byte>, bool, Result<IReadOnlyList<GeodataKind>>>? scanRuleProvider = null)
{
    private const int GeodataLimit = 64 * 1024 * 1024;
    private const int ProviderLimit = 16 * 1024 * 1024;
    private const UnixFileMode FileModePrivate = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private const UnixFileMode DirectoryModePrivate = FileModePrivate | UnixFileMode.UserExecute;
    private readonly SemaphoreSlim _promotion = new(1, 1);

    public async ValueTask<Result<GeodataStatusDto>> GetGeodataStatusAsync(
        GetGeodataStatusQuery query, CancellationToken cancellationToken = default)
    {
        var active = await store.LoadActiveAsync(cancellationToken);
        if (active.IsFailure) return active.Error;
        var installed = await assets.ListByKindAsync(MaterializedAssetKind.Geodata, cancellationToken);
        return installed.Map(rows => new GeodataStatusDto(rows, active.Value?.RequiredGeodataKinds.Order().ToArray() ?? []));
    }

    public async ValueTask<Result<ProvidersStatusDto>> GetProvidersStatusAsync(
        GetProvidersStatusQuery query, CancellationToken cancellationToken = default)
    {
        var all = await assets.ListAllAsync(cancellationToken);
        return all.Map(rows => new ProvidersStatusDto(
            rows.Where(a => a.AssetKind == MaterializedAssetKind.ProxyProvider).ToArray(),
            rows.Where(a => a.AssetKind == MaterializedAssetKind.RuleProvider).ToArray()));
    }

    public async ValueTask<Result<MaterializedAssetDto>> FetchGeodataAsync(
        FetchGeodataCommand command, CancellationToken cancellationToken = default)
    {
        if (!Enum.IsDefined(command.Kind) || command.PinnedVersion is { } pin &&
            (pin.Length is 0 or > 128 || pin.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('.' or '-' or '_' or '+'))))
            return new InvalidValueError("Invalid geodata kind or pinned version.");
        return await PromoteAsync(MaterializedAssetKind.Geodata, command.Kind.ToString(), command.Kind,
            command.SourceUri, null, command.ExpectedSha256Hex, command.PinnedVersion, null, cancellationToken);
    }

    public async ValueTask<Result<MaterializedAssetDto>> ImportGeodataAsync(
        ImportGeodataCommand command, CancellationToken cancellationToken = default)
    {
        if (!Enum.IsDefined(command.Kind) || string.IsNullOrWhiteSpace(command.LocalSourcePath))
            return new InvalidValueError("Invalid geodata kind or local source.");
        return await PromoteAsync(MaterializedAssetKind.Geodata, command.Kind.ToString(), command.Kind,
            null, command.LocalSourcePath, command.ExpectedSha256Hex, null, null, cancellationToken);
    }

    public async ValueTask<Result<MaterializedAssetDto>> SyncProviderAsync(
        SyncProviderCommand command, CancellationToken cancellationToken = default)
    {
        var name = ProviderName.Create(command.ProviderName);
        if (name.IsFailure) return name.Error;
        if (command.Kind is not (MaterializedAssetKind.ProxyProvider or MaterializedAssetKind.RuleProvider))
            return new InvalidValueError("Expected a proxy or rule provider.");
        var active = await store.LoadActiveAsync(cancellationToken);
        if (active.IsFailure) return active.Error;
        var format = command.Kind == MaterializedAssetKind.RuleProvider
            ? active.Value?.RuleProviders.FirstOrDefault(p => p.Name == name.Value)?.Format ?? RuleSetFormat.Structured
            : RuleSetFormat.Structured;
        // The compiler adapter owns the mapping from provider identity and format to a materialized basename.
        var fileName = providerFileName(command.Kind, name.Value.Value, format);
        if (fileName is not { Length: >= 1 and <= 128 } || !char.IsAsciiLetterOrDigit(fileName[0])
            || fileName.Contains("..", StringComparison.Ordinal) || fileName.EndsWith(".prev", StringComparison.Ordinal)
            || fileName.Any(c => !char.IsAsciiLetterLower(c) && !char.IsAsciiDigit(c) && c is not ('.' or '-' or '_')))
            return new InvalidValueError("Invalid materialized provider name.");
        return await PromoteAsync(command.Kind, name.Value.Value, null, command.SourceUri, null,
            command.ExpectedSha256Hex, null, fileName, cancellationToken);
    }

    private async ValueTask<Result<MaterializedAssetDto>> PromoteAsync(MaterializedAssetKind kind, string name,
        GeodataKind? geodata, Uri? source, string? localPath, string digest, string? pin, string? fileName, CancellationToken ct)
    {
        if (ContentDigest.Create(digest).IsFailure) return new InvalidValueError("Expected a lowercase SHA-256 digest.");
        var limit = geodata.HasValue ? GeodataLimit : ProviderLimit;
        await _promotion.WaitAsync(ct);
        try
        {
            var opened = await OpenSourceAsync();
            if (opened.IsFailure) return opened.Error;
            using var input = opened.Value;
            if (!Path.IsPathFullyQualified(stagingDirectory) || Path.GetFullPath(stagingDirectory) != stagingDirectory)
                return new InvalidValueError("Expected an absolute staging directory.");
            var directory = Directory.CreateDirectory(stagingDirectory, DirectoryModePrivate);
            for (var current = directory; current is not null; current = current.Parent)
                if (current.LinkTarget is not null) return new SecurityViolationError("Staging path contains a link.");
            if (directory.UnixFileMode != DirectoryModePrivate)
                return new SecurityViolationError("Asset staging directory must be private.");

            // SECURITY INVARIANT: INV-NO-PRIV-DOWNLOADS
            // Hash exactly the bytes transferred. Only a private, exclusively created file crosses the boundary.
            var staged = Path.Combine(stagingDirectory, Path.GetRandomFileName());
            var output = new FileStream(staged, new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                Share = FileShare.None,
                UnixCreateMode = FileModePrivate,
                Options = FileOptions.Asynchronous,
            });
            try
            {
                long size = 0;
                await using (output)
                {
                    using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                    var buffer = new byte[64 * 1024];
                    int read;
                    while ((read = await input.ReadAsync(buffer, ct)) > 0)
                    {
                        size += read;
                        if (size > limit) return new InvalidValueError("Asset exceeds the size limit.");
                        hash.AppendData(buffer, 0, read);
                        await output.WriteAsync(buffer.AsMemory(0, read), ct);
                    }
                    if (size == 0 || Convert.ToHexStringLower(hash.GetHashAndReset()) != digest)
                        return new SecurityViolationError("Asset digest or size mismatch.");
                }

                // SECURITY INVARIANT: INV-NO-PRIV-DOWNLOADS
                // Daemon-side fail-fast check: validate rule-provider payloads and verify their required geodata
                // dependencies exist before forwarding a staged provider across daemon.sock to Root.
                if (kind == MaterializedAssetKind.RuleProvider && fileName is not null && scanRuleProvider is not null)
                {
                    var activeConfig = await store.LoadActiveAsync(ct);
                    if (activeConfig.IsFailure) return activeConfig.Error;
                    var geodataMode = activeConfig.Value?.Basic.GeodataMode ?? false;
                    var stagedBytes = await File.ReadAllBytesAsync(staged, ct);
                    var scanResult = scanRuleProvider(fileName, stagedBytes, geodataMode);
                    if (scanResult.IsFailure) return scanResult.Error;
                    if (scanResult.Value.Count != 0)
                    {
                        var installedGeo = await assets.ListByKindAsync(MaterializedAssetKind.Geodata, ct);
                        if (installedGeo.IsFailure) return installedGeo.Error;
                        var missing = scanResult.Value.Where(req => !installedGeo.Value.Any(a =>
                            a.AssetKind == MaterializedAssetKind.Geodata && a.Name == req.ToString() && a.SizeBytes > 0)).ToHashSet();
                        if (missing.Count != 0) return new GeodataRequiredError(missing);
                    }
                }

                // A provider success acknowledges the supervisor's atomic placement and byte comparison.
                UnitResult installed;
                if (geodata is { } geo)
                    installed = await supervisor.InstallStagedGeodataAsync(geo, staged, digest, ct);
                else if (fileName is not null)
                    installed = await supervisor.InstallStagedProviderAsync(kind, fileName, staged, digest, ct);
                else
                    return new InvalidValueError("Missing provider name.");
                if (installed.IsFailure) return installed.Error;
                if (geodata is not null)
                {
                    var observed = await supervisor.GetGeodataStatusAsync(ct);
                    if (observed.IsFailure) return observed.Error;
                    if (!observed.Value.Any(a => a.Kind == geodata && a.SizeBytes == size && a.Sha256Hex == digest))
                        return new SecurityViolationError("Promoted geodata could not be confirmed.");
                }

                var asset = new MaterializedAssetDto(kind, name, digest, size, pin, clock.GetUtcNow());
                var saved = await assets.UpsertPromotedAsync(asset, CancellationToken.None);
                return saved.IsFailure ? saved.Error : asset;
            }
            finally { File.Delete(staged); }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return new UnavailableError("The asset could not be read, staged or cleaned up safely.");
        }
        finally { _promotion.Release(); }

        async ValueTask<Result<Stream>> OpenSourceAsync()
        {
            var invalid = new InvalidValueError("Invalid asset source or size.");
            if (localPath is not null)
            {
                if (!Path.IsPathFullyQualified(localPath) || localPath.Any(char.IsControl)
                    || Path.GetFullPath(localPath) != localPath) return invalid;

                // SECURITY INVARIANT: INV-SECRETS-ISOLATED & PRES-ROOT-PLACEMENT
                // Never let an Administer caller probe or hash SwitchBoard's own installation tree
                // (switchboard-3.db, leaf.key, staging, or state files) via local geodata import.
                var forbiddenRoot = ResolveOwnedInstallationRoot();
                var normalizedSource = NormalizeMacPath(localPath);
                if (forbiddenRoot is not null && IsInsideTree(normalizedSource, forbiddenRoot))
                {
                    return new SecurityViolationError("Refusing to import a file inside SwitchBoard's owned installation tree.");
                }

                if (localFileOpener is not null)
                {
                    return localFileOpener.OpenRegularNoFollow(localPath, limit, forbiddenRoot);
                }

                var file = new FileInfo(localPath);
                if (!file.Exists || file.LinkTarget is not null || file.Length <= 0 || file.Length > limit) return invalid;
                for (var parent = file.Directory; parent is not null; parent = parent.Parent)
                    if (parent.LinkTarget is not null) return invalid;
                return new FileStream(localPath, FileMode.Open, FileAccess.Read, FileShare.Read, 65536,
                    FileOptions.Asynchronous | FileOptions.SequentialScan);
            }
            if (source is not { IsAbsoluteUri: true, Scheme: "https", UserInfo.Length: 0, Fragment.Length: 0 }) return invalid;
            var fetched = await fetcher.FetchVerifiedAssetAsync(source, digest, limit, ct);
            if (fetched.IsFailure) return fetched.Error;
            if (fetched.Value.Length > limit) return invalid;
            return new MemoryStream(fetched.Value, writable: false);
        }
    }

    private string? ResolveOwnedInstallationRoot()
    {
        if (!string.IsNullOrWhiteSpace(ownedInstallationRoot))
        {
            return NormalizeMacPath(Path.TrimEndingDirectorySeparator(Path.GetFullPath(ownedInstallationRoot)));
        }

        if (!Path.IsPathFullyQualified(stagingDirectory))
        {
            return null;
        }

        var staging = Path.TrimEndingDirectorySeparator(Path.GetFullPath(stagingDirectory));
        var dataDir = Path.GetDirectoryName(staging);
        var baseDir = dataDir is not null && string.Equals(Path.GetFileName(dataDir), "data", StringComparison.Ordinal)
            ? Path.GetDirectoryName(dataDir)
            : dataDir;
        return baseDir is { Length: > 1 } ? NormalizeMacPath(Path.TrimEndingDirectorySeparator(baseDir)) : null;
    }

    private static string NormalizeMacPath(string path) =>
        path.StartsWith("/var/", StringComparison.OrdinalIgnoreCase)
        || path.StartsWith("/tmp/", StringComparison.OrdinalIgnoreCase)
            ? "/private" + path
            : path;

    private static bool IsInsideTree(string candidatePath, string forbiddenRoot) =>
        string.Equals(candidatePath, forbiddenRoot, StringComparison.OrdinalIgnoreCase) ||
        candidatePath.StartsWith(forbiddenRoot + "/", StringComparison.OrdinalIgnoreCase);
}
