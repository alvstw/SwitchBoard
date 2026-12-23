using System.ComponentModel;
using System.Diagnostics;
using System.Text;
using System.Text.Unicode;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;

namespace SwitchBoard.Network.Mihomo.Control;

public interface IMihomoOfflineValidator
{
    ValueTask<UnitResult> ValidateAsync(
        EngineExecutable engine,
        string stagedConfigPath,
        string expectedProviderRootPath,
        string geodataDirectory,
        CancellationToken cancellationToken = default);
}

public sealed class MihomoOfflineValidator(TimeProvider? timeProvider = null, string? scratchParentDirectory = null) : IMihomoOfflineValidator
{
    private const int AssetLimit = 64 * 1024 * 1024;
    private static readonly UnavailableError Unavailable = new("Offline engine validation could not complete.");
    private readonly TimeProvider _timeProvider = timeProvider ?? TimeProvider.System;
    private readonly string? _scratchParentDirectory = scratchParentDirectory;

    public async ValueTask<UnitResult> ValidateAsync(
        EngineExecutable engine,
        string stagedConfigPath,
        string expectedProviderRootPath,
        string geodataDirectory,
        CancellationToken cancellationToken = default)
    {
        try
        {
            // SECURITY INVARIANT: INV-ROOT-CLOSED-CONFIG
            // Verify exactly one bounded snapshot, then pass only those bytes to the sandbox.
            var bytes = EngineFiles.ReadConfiguration(stagedConfigPath);
            if (!Utf8.IsValid(bytes))
            {
                return new ValidationFailedError("The staged configuration must be UTF-8.");
            }

            var yaml = Encoding.UTF8.GetString(bytes);
            if (new MihomoConfigVerifier().Verify(yaml, expectedProviderRootPath).IsFailure)
            {
                return new ValidationFailedError("The staged configuration failed structural verification.");
            }

            cancellationToken.ThrowIfCancellationRequested();
            string? home = null;
            try
            {
                if (_scratchParentDirectory is not null)
                {
                    home = EngineFiles.CreatePrivateScratchDirectory(_scratchParentDirectory, "validate-");
                }
                else if (EngineFiles.IsRootProcess())
                {
                    return Unavailable;
                }
                else
                {
                    var scratch = Directory.CreateTempSubdirectory("switchboard-validation-");
                    home = scratch.FullName;
                    if (home.StartsWith("/var/", StringComparison.Ordinal) || home.StartsWith("/tmp/", StringComparison.Ordinal))
                    {
                        home = "/private" + home;
                    }
                }

                if (home.Any(ch => ch is '"' or '\\' || char.IsControl(ch)) || File.GetUnixFileMode(home) != EngineFiles.PrivateDirectory)
                {
                    return Unavailable;
                }

                // SECURITY INVARIANT: INV-NO-PRIV-DOWNLOADS
                // -d is disposable. Resolve required geodata across BOTH the main config and every referenced
                // classical rule provider, verify structural integrity, and stage into -d before mihomo -t runs.
                var resolvedAssets = ResolveAllRequiredAssets(yaml, expectedProviderRootPath);
                if (resolvedAssets.IsFailure)
                {
                    return resolvedAssets.Error;
                }

                foreach (var asset in resolvedAssets.Value)
                {
                    try
                    {
                        var sourcePath = Path.Combine(geodataDirectory, asset.StoredFileName);
                        var assetBytes = ReadBoundedRegularFile(sourcePath, AssetLimit);
                        var integrity = MihomoGeodataCatalog.VerifyGeodataIntegrity(asset.Kind, assetBytes);
                        if (integrity.IsFailure)
                        {
                            return integrity.Error;
                        }

                        await using var destination = CreatePrivateFile(Path.Combine(home, asset.EngineFileName));
                        await destination.WriteAsync(assetBytes, cancellationToken);
                    }
                    catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException)
                    {
                        return new BusinessRuleError("Required geodata asset is not installed.");
                    }
                }

                var config = Path.Combine(home, "staged.yaml");
                await using (var snapshot = CreatePrivateFile(config))
                {
                    await snapshot.WriteAsync(bytes, cancellationToken);
                }

                var start = EngineProcess.Create("/usr/bin/sandbox-exec", home);
                // SECURITY INVARIANT: INV-ROOT-CLOSED-CONFIG
                // Allow mihomo -t to read only verified local file providers under expectedProviderRootPath.
                start.Environment["SAFE_PATHS"] = EngineFiles.FormatSafePaths(expectedProviderRootPath);
                start.ArgumentList.Add("-p");
                start.ArgumentList.Add("(version 1)(allow default)(deny network*)(deny process-fork)(deny file-write*)" +
                    "(deny file-read-data (subpath \"/Library/Application Support/SwitchBoard/tls\")" +
                    " (subpath \"/Library/Application Support/SwitchBoard/anchors\")" +
                    " (subpath \"/Library/Application Support/SwitchBoard/data\")" +
                    " (subpath \"/Library/Application Support/SwitchBoard/state\"))" +
                    $"(allow file-write* (subpath \"{home}\"))");
                start.ArgumentList.Add(engine.Path);
                start.ArgumentList.Add("-d");
                start.ArgumentList.Add(home);
                start.ArgumentList.Add("-t");
                start.ArgumentList.Add("-f");
                start.ArgumentList.Add(config);

                var pin = MihomoBinaryVerifier.Verify(engine.Path, engine.Sha256Hex, engine.SizeBytes);
                if (pin.TryGetError(out var pinError))
                {
                    return pinError;
                }

                return await RunAsync(start, cancellationToken);
            }
            finally
            {
                if (home is not null && Directory.Exists(home))
                {
                    Directory.Delete(home, recursive: true);
                }
            }
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException
            or Win32Exception or InvalidOperationException or OperationCanceledException)
        {
            return Unavailable;
        }
    }

    private static FileStream CreatePrivateFile(string path) => new(path, new FileStreamOptions
    {
        Mode = FileMode.CreateNew,
        Access = FileAccess.Write,
        Share = FileShare.None,
        UnixCreateMode = EngineFiles.PrivateFile,
    });

    internal static IReadOnlyList<string> RequiredAssets(string yaml) =>
        MihomoGeodataCatalog.RequiredAssets(yaml).Select(static asset => asset.EngineFileName).ToArray();

    // SECURITY INVARIANT: INV-NO-PRIV-DOWNLOADS & INV-ROOT-CLOSED-CONFIG
    // Inspect every referenced rule-provider file (re-verifying its closed schema) so classical GEOIP/GEOSITE/IP-ASN
    // rules inside providers cannot bypass required geodata verification and trigger a privileged download in mihomo.
    public static Result<IReadOnlyList<MihomoGeodataAsset>> ResolveAllRequiredAssets(string yaml, string providerRootPath)
    {
        var required = new Dictionary<GeodataKind, MihomoGeodataAsset>();
        foreach (var asset in MihomoGeodataCatalog.RequiredAssets(yaml))
        {
            required[asset.Kind] = asset;
        }

        var ruleProviderPaths = MihomoGeodataCatalog.ReferencedRuleProviderPaths(yaml);
        if (ruleProviderPaths.Count == 0)
        {
            return required.Values.ToArray();
        }

        const int providerLimit = 16 * 1024 * 1024;
        var expectedRuleDir = Path.TrimEndingDirectorySeparator(Path.GetFullPath(Path.Combine(providerRootPath, "rule")));
        var expectedRulePrefix = expectedRuleDir + "/";
        var physicalRulePrefix = EngineFiles.PhysicalPath(expectedRuleDir) + "/";
        var geodataMode = MihomoGeodataCatalog.IsGeodataModeEnabled(yaml);

        foreach (var declaredPath in ruleProviderPaths)
        {
            if (declaredPath.Contains("..", StringComparison.Ordinal)
                || declaredPath.Contains('\\', StringComparison.Ordinal)
                || (!declaredPath.StartsWith(expectedRulePrefix, StringComparison.Ordinal)
                    && !declaredPath.StartsWith(physicalRulePrefix, StringComparison.Ordinal)))
            {
                return new SecurityViolationError("Rule provider path escapes the verified rule provider directory.");
            }

            var fileName = Path.GetFileName(declaredPath);
            if (!(fileName.EndsWith(".yaml", StringComparison.Ordinal) || fileName.EndsWith(".txt", StringComparison.Ordinal)))
            {
                return new SecurityViolationError("Rule provider must use '.yaml' or '.txt'.");
            }

            byte[] providerBytes;
            try
            {
                providerBytes = ReadBoundedRegularFile(declaredPath, providerLimit);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException)
            {
                return new BusinessRuleError("Referenced rule provider file is missing or unreadable.");
            }

            var payloadCheck = MihomoConfigVerifier.VerifyProviderPayload("rule", fileName, providerBytes, providerLimit);
            if (payloadCheck.IsFailure)
            {
                return payloadCheck.Error;
            }

            foreach (var asset in MihomoGeodataCatalog.RequiredAssetsForRuleProvider(fileName, providerBytes, geodataMode))
            {
                required[asset.Kind] = asset;
            }
        }

        return required.Values.ToArray();
    }

    public static UnitResult VerifyRequiredGeodataInDirectory(
        string yaml,
        string providerRootPath,
        string geodataDirectory,
        bool useEngineFileNames)
    {
        var resolved = ResolveAllRequiredAssets(yaml, providerRootPath);
        if (resolved.IsFailure)
        {
            return resolved.Error;
        }

        foreach (var asset in resolved.Value)
        {
            var fileName = useEngineFileNames ? asset.EngineFileName : asset.StoredFileName;
            var path = Path.Combine(geodataDirectory, fileName);
            byte[] assetBytes;
            try
            {
                assetBytes = ReadBoundedRegularFile(path, AssetLimit);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException)
            {
                return new BusinessRuleError("Required geodata asset is not installed.");
            }

            var integrity = MihomoGeodataCatalog.VerifyGeodataIntegrity(asset.Kind, assetBytes);
            if (integrity.IsFailure)
            {
                return integrity.Error;
            }
        }

        return UnitResult.Success();
    }

    private static byte[] ReadBoundedRegularFile(string path, int maxBytes)
    {
        using var stream = EngineFiles.OpenRegular(path, maxBytes);
        using var copy = new MemoryStream();
        var buffer = new byte[64 * 1024];
        var total = 0;
        int read;
        while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
        {
            total += read;
            if (total > maxBytes)
            {
                throw new IOException("Asset exceeded the allowed size limit.");
            }

            copy.Write(buffer, 0, read);
        }

        return copy.ToArray();
    }

    // No lines accumulated or text decoded. Terminate a validator that floods either pipe.
    private static async Task DiscardAsync(Stream stream, CancellationTokenSource stop)
    {
        var buffer = new byte[8192];
        var remaining = 1024 * 1024;
        int count;
        while ((count = await stream.ReadAsync(buffer, stop.Token)) > 0)
        {
            remaining -= count;
            if (remaining < 0)
            {
                stop.Cancel();
                return;
            }
        }
    }

    private async ValueTask<UnitResult> RunAsync(ProcessStartInfo start, CancellationToken cancellationToken)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10), _timeProvider);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, deadline.Token);
        linked.Token.ThrowIfCancellationRequested();
        using var process = Process.Start(start);
        if (process is null)
        {
            return Unavailable;
        }

        try
        {
            process.StandardInput.Close();
            var stdout = DiscardAsync(process.StandardOutput.BaseStream, linked);
            var stderr = DiscardAsync(process.StandardError.BaseStream, linked);
            await process.WaitForExitAsync(linked.Token);
            await Task.WhenAll(stdout, stderr).WaitAsync(linked.Token);
            linked.Token.ThrowIfCancellationRequested();
            return process.ExitCode == 0
                ? UnitResult.Success()
                : new ValidationFailedError("The engine rejected the staged configuration.");
        }
        finally
        {
            if (!process.HasExited)
            {
                process.Kill();
                await process.WaitForExitAsync(CancellationToken.None);
            }
        }
    }
}
