using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Mihomo;
using SwitchBoard.Root.Ipc;
using SwitchBoard.Root.Layout;
using SwitchBoard.Root.MacOS.Native;

namespace SwitchBoard.Root.Storage;

public sealed class StagedAssetPromoter(RootLayout layout, RootFilesystem files, uint? serviceUid = null)
{
    private const int GeodataLimit = MihomoGeodataCatalog.MaxAssetBytes;
    private const int ProviderLimit = 16 * 1024 * 1024;

    private static string? FileName(GeodataKind kind) => MihomoGeodataCatalog.Find(kind)?.StoredFileName;

    public UnitResult InstallGeodata(GeodataKind kind, string stagedSourcePath, string expectedSha256Hex) =>
        FileName(kind) is { } name
            ? Promote(layout.EngineGeodataDir, name, stagedSourcePath, expectedSha256Hex, GeodataLimit)
            : new InvalidValueError("Unsupported geodata kind.");

    public GeodataStatusResponse GetGeodataStatus()
    {
        var entries = new List<GeodataStatusEntry>();
        foreach (var kind in Enum.GetValues<GeodataKind>())
        {
            var path = layout.EngineGeodataDir + "/" + FileName(kind);
            if (files.Exists(path))
            {
                var bytes = files.ReadFileBounded(path, GeodataLimit);
                entries.Add(new(kind, bytes.Length, PrivateFiles.Digest(bytes)));
            }
        }

        return new(entries);
    }

    // SECURITY INVARIANT: INV-NO-PRIV-DOWNLOADS & INV-ROOT-CLOSED-CONFIG
    // A provider cannot occupy another provider's backup, choose a directory, or smuggle non-whitelisted YAML/proxy keys.
    public UnitResult InstallProvider(string providerKind, string fileName, string stagedSourcePath, string expectedSha256Hex)
    {
        if (providerKind is not ("proxy" or "rule") || fileName is not { Length: >= 1 and <= 128 } ||
            !char.IsAsciiLetterOrDigit(fileName[0]) || fileName.Contains("..", StringComparison.Ordinal) ||
            fileName.EndsWith(".prev", StringComparison.Ordinal) ||
            fileName.Any(c => !char.IsAsciiLetterLower(c) && !char.IsAsciiDigit(c) && c is not ('.' or '-' or '_')))
        {
            return new InvalidValueError("Invalid provider kind or basename.");
        }

        var validExtension = providerKind == "proxy"
            ? fileName.EndsWith(".yaml", StringComparison.Ordinal)
            : fileName.EndsWith(".yaml", StringComparison.Ordinal)
              || fileName.EndsWith(".txt", StringComparison.Ordinal)
              || fileName.EndsWith(".mrs", StringComparison.Ordinal);
        if (!validExtension)
        {
            return new InvalidValueError("Unsupported provider file extension.");
        }

        return Promote(providerKind == "proxy" ? layout.ProxyProvidersDir : layout.RuleProvidersDir,
            fileName, stagedSourcePath, expectedSha256Hex, ProviderLimit, providerKind);
    }

    private UnitResult Promote(string directory, string name, string source, string digest, int limit, string? providerKind = null)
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

            if (providerKind is not null)
            {
                var verified = MihomoConfigVerifier.VerifyProviderPayload(providerKind, name, bytes, limit);
                if (verified.IsFailure)
                {
                    return verified.Error;
                }
            }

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
            return UnitResult.Success();
        }
        catch (Exception ex) when (PrivateFiles.IsStorageFailure(ex))
        {
            return new UnavailableError("Staged asset could not be read or promoted safely.");
        }
    }
}
