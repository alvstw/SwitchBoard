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

public sealed class MihomoOfflineValidator(TimeProvider? timeProvider = null) : IMihomoOfflineValidator
{
    private const int AssetLimit = 64 * 1024 * 1024;
    private static readonly UnavailableError Unavailable = new("Offline engine validation could not complete.");
    private readonly TimeProvider _timeProvider = timeProvider ?? TimeProvider.System;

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
            var scratch = Directory.CreateTempSubdirectory("switchboard-validation-");
            try
            {
                var home = scratch.FullName;
                if (home.StartsWith("/var/", StringComparison.Ordinal))
                {
                    home = "/private" + home;
                }

                if (home.Any(ch => ch is '"' or '\\' || char.IsControl(ch)) || File.GetUnixFileMode(home) != EngineFiles.PrivateDirectory)
                {
                    return Unavailable;
                }

                // SECURITY INVARIANT: INV-NO-PRIV-DOWNLOADS
                // -d is disposable. Make every required local asset available there before starting the engine.
                foreach (var asset in MihomoGeodataCatalog.RequiredAssets(yaml))
                {
                    try
                    {
                        var sourcePath = Path.Combine(geodataDirectory, asset.StoredFileName);
                        if (!File.Exists(sourcePath) && asset.EngineFileName != asset.StoredFileName)
                        {
                            sourcePath = Path.Combine(geodataDirectory, asset.EngineFileName);
                        }

                        await using var source = EngineFiles.OpenRegular(sourcePath, AssetLimit);
                        await using var destination = CreatePrivateFile(Path.Combine(home, asset.EngineFileName));
                        await CopyAssetAsync(source, destination, cancellationToken);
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
                scratch.Delete(recursive: true);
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

    private static async Task CopyAssetAsync(Stream source, Stream destination, CancellationToken token)
    {
        var buffer = new byte[64 * 1024];
        var remaining = source.Length;
        if (remaining is <= 0 or > AssetLimit)
        {
            throw new IOException("Invalid geodata size.");
        }

        while (remaining > 0)
        {
            var slice = buffer.AsMemory(0, (int)Math.Min(remaining, buffer.Length));
            await source.ReadExactlyAsync(slice, token);
            await destination.WriteAsync(slice, token);
            remaining -= slice.Length;
        }

        if (source.ReadByte() != -1)
        {
            throw new IOException("Geodata changed during validation.");
        }
    }

    internal static IReadOnlyList<string> RequiredAssets(string yaml) =>
        MihomoGeodataCatalog.RequiredAssets(yaml).Select(static asset => asset.EngineFileName).ToArray();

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
