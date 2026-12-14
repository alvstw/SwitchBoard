using System.ComponentModel;
using System.Diagnostics;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using SwitchBoard.Kernel;

namespace SwitchBoard.Network.Mihomo.Control;

public interface IEngineProcessRunner
{
    int? Pid { get; }
    event Action<long, int>? Exited;

    Result<int> Start(EngineExecutable engine, long generation);
    UnitResult SendSigTerm(int pid);
    UnitResult SendSigKill(int pid);
}

internal static class EngineProcess
{
    internal static ProcessStartInfo Create(string executable, string home)
    {
        var start = new ProcessStartInfo(executable)
        {
            UseShellExecute = false,
            WorkingDirectory = home,
            RedirectStandardInput = true,
            RedirectStandardError = true,
            RedirectStandardOutput = true,
        };
        start.Environment.Clear();
        start.Environment["PATH"] = "/usr/bin:/bin";
        start.Environment["HOME"] = home;
        return start;
    }
}

public sealed class MihomoProcessLauncher : IEngineProcessRunner
{
    private readonly Lock _gate = new();
    private readonly string _home;
    private readonly string _activeConfig;
    private readonly string _socket;
    private readonly BoundedRotatingLogSink _logs;
    private Process? _child;

    public MihomoProcessLauncher(
        string engineHomeDir, string activeConfigPath, string socketPath, string logPath, TimeProvider? timeProvider = null)
    {
        _home = EngineFiles.RequirePath(engineHomeDir);
        _activeConfig = EngineFiles.RequirePath(activeConfigPath);
        _socket = EngineFiles.RequirePath(socketPath);
        if (Path.GetFileName(_socket) != "mihomo.sock")
        {
            throw new ArgumentException("Unexpected engine socket name.", nameof(socketPath));
        }

        _logs = new BoundedRotatingLogSink(logPath, timeProvider);
    }

    public event Action<long, int>? Exited;

    public int? Pid
    {
        get
        {
            lock (_gate)
            {
                return _child is { HasExited: false } child ? child.Id : null;
            }
        }
    }

    public Result<int> Start(EngineExecutable engine, long generation)
    {
        lock (_gate)
        {
            if (_child is not null)
            {
                return new ConflictError("An engine process is already supervised.");
            }

            try
            {
                // SECURITY INVARIANT: INV-ROOT-CLOSED-CONFIG
                var bytes = EngineFiles.ReadConfiguration(_activeConfig);
                var engineDir = Path.GetDirectoryName(_activeConfig)!;
                var providers = Path.Combine(engineDir, "providers");
                if (MihomoConfigVerifier.VerifyYaml(bytes, providers).IsFailure)
                {
                    return new ValidationFailedError("The active configuration failed structural verification.");
                }

                EngineFiles.EnsurePrivateDirectory(_home);
                // SECURITY INVARIANT: INV-NO-PRIV-DOWNLOADS
                // The live engine resolves assets relative to -d. Refuse missing or structurally invalid geodata
                // across both the active config and all referenced classical rule providers before launch.
                var assetsCheck = MihomoOfflineValidator.VerifyRequiredGeodataInDirectory(
                    Encoding.UTF8.GetString(bytes), providers, _home, useEngineFileNames: true);
                if (assetsCheck.IsFailure)
                {
                    return assetsCheck.Error;
                }

                // SECURITY INVARIANT: INV-ROOT-CONTROLLER-ISOLATED & INV-ROOT-CLOSED-CONFIG
                // The unauthenticated engine socket is safe only inside the supervisor's private directory.
                // Pin mihomo's SAFE_PATHS allowlist strictly to engine/providers, engine/active.yaml, and engine/revisions
                // so hot-reloads and file providers work without ever opening arbitrary host paths.
                EngineFiles.EnsurePrivateDirectory(Path.GetDirectoryName(_socket)!);
                var start = EngineProcess.Create(engine.Path, _home);
                start.Environment["SAFE_PATHS"] = EngineFiles.FormatSafePaths(
                    providers,
                    Path.Combine(engineDir, "active.yaml"),
                    Path.Combine(engineDir, "revisions"));
                start.ArgumentList.Add("-d");
                start.ArgumentList.Add(_home);
                start.ArgumentList.Add("-f");
                start.ArgumentList.Add(_activeConfig);
                start.ArgumentList.Add("-ext-ctl-unix");
                start.ArgumentList.Add(_socket);

                // SECURITY INVARIANT: INV-ENGINE-PINNED
                var pin = MihomoBinaryVerifier.Verify(engine.Path, engine.Sha256Hex, engine.SizeBytes);
                if (pin.TryGetError(out var error))
                {
                    return error;
                }

                RemoveStaleSocket();
                var process = Process.Start(start);
                if (process is null)
                {
                    return new UnavailableError("The engine could not be started.");
                }

                _child = process;
                var pid = process.Id;
                _ = ObserveAsync(process, generation);
                return pid;
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or Win32Exception
                or InvalidOperationException or ArgumentException or SocketException)
            {
                return new UnavailableError("The engine could not be started safely.");
            }
        }
    }

    public UnitResult SendSigTerm(int pid) => Signal(pid, 15);

    public UnitResult SendSigKill(int pid) => Signal(pid, 9);

    [DllImport("/usr/lib/libSystem.B.dylib", EntryPoint = "kill")]
    private static extern int Kill(int pid, int signal);

    private UnitResult Signal(int pid, int signal)
    {
        lock (_gate)
        {
            // SECURITY INVARIANT: INV-ENGINE-PINNED
            // Never address a process group, another generation's PID, or an unrelated process.
            if (pid <= 1 || _child is null || _child.Id != pid || _child.HasExited)
            {
                return new NotFoundError("The supervised engine process is no longer running.");
            }

            return Kill(pid, signal) == 0 ? UnitResult.Success() : new UnavailableError("The engine signal failed.");
        }
    }

    private void RemoveStaleSocket()
    {
        if (!EngineFiles.HasOwnedSocket(_socket))
        {
            return;
        }

        using var probe = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified) { Blocking = false };
        try
        {
            probe.Connect(new UnixDomainSocketEndPoint(_socket));
            throw new IOException("The controller socket is in use.");
        }
        catch (SocketException error) when (error.SocketErrorCode == SocketError.ConnectionRefused)
        {
            File.Delete(_socket);
        }
    }

    private async Task ObserveAsync(Process process, long generation)
    {
        await Task.Yield();
        process.StandardInput.Close();
        var stdout = DrainAsync(process.StandardOutput.BaseStream, false);
        var stderr = DrainAsync(process.StandardError.BaseStream, true);
        await process.WaitForExitAsync();
        var exitCode = process.ExitCode;
        await Task.WhenAll(stdout, stderr);
        lock (_gate)
        {
            _child = null;
            process.Dispose();
        }

        Exited?.Invoke(generation, exitCode);
    }

    private async Task DrainAsync(Stream stream, bool standardError)
    {
        var buffer = new byte[8192];
        try
        {
            int count;
            while ((count = await stream.ReadAsync(buffer)) != 0)
            {
                try
                {
                    _logs.Write(buffer.AsSpan(0, count), standardError);
                }
                catch (Exception error) when (error is IOException or UnauthorizedAccessException)
                {
                    // A full or unavailable log must not block the engine's output pipe.
                }
            }
        }
        catch (IOException)
        {
            // The child closed its pipe.
        }
    }
}
