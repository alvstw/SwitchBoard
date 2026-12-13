using SwitchBoard.Kernel;
using SwitchBoard.Network.Mihomo;
using SwitchBoard.Network.Mihomo.Control;
using SwitchBoard.Release;
using SwitchBoard.Root.Ipc;
using SwitchBoard.Root.Layout;
using SwitchBoard.Root.MacOS.Dns;
using SwitchBoard.Root.MacOS.Native;
using SwitchBoard.Root.MacOS.Network;
using SwitchBoard.Root.MacOS.Routing;
using SwitchBoard.Root.MacOS.SystemProxy;
using SwitchBoard.Root.Storage;

namespace SwitchBoard.Root.Runtime;

public sealed class MacRootRuntimeServices : IRootRuntimeServices, IDisposable
{
    private readonly RootLayout _layout;
    private readonly RootFilesystem _files;
    private readonly TimeProvider _clock;
    private readonly IMacNetworkAdapter _network;
    private readonly MihomoOfflineValidator _validator;
    private readonly MihomoProcessLauncher _launcher;
    private readonly Lazy<MihomoSocketControllerClient> _controller;
    private readonly EngineExecutable? _testEngine;
    private readonly string _launchSnapshot;

    public MacRootRuntimeServices(RootLayout layout, RootFilesystem files, TimeProvider clock, EngineExecutable? testEngine = null)
    {
        if (layout.IsSandbox != files.IsSandbox || testEngine is not null && !layout.IsSandbox)
        {
            throw new ArgumentException("Inconsistent runtime isolation.");
        }

        _layout = layout;
        _files = files;
        _clock = clock;
        _testEngine = testEngine;
        _network = new MacNetworkAdapter(new SystemProxyReconciler(new MacSystemProxyBackend(), files));
        _validator = new(clock);
        _launchSnapshot = layout.EngineDir + "/launch.yaml";
        _launcher = new(layout.EngineHomeDir, _launchSnapshot, layout.EngineSocketPath, layout.EngineLogPath, clock);
        _controller = new(() => new(layout.EngineSocketPath, layout.ActiveConfigPath, timeProvider: clock));
    }

    public event Action<long, int>? EngineProcessExited
    {
        add => _launcher.Exited += value;
        remove => _launcher.Exited -= value;
    }

    public IRootEngineController Controller => _controller.Value;

    // SECURITY INVARIANT: PRES-ROOT-PLACEMENT
    // A rehearsal cannot open a system tunnel, register DNS, or change system preferences.
    public Result<IGuardTunnelHandle> OpenGuardTunnel(bool blockIpv6, IReadOnlyList<RoutePrefix> guardRoutes, Action<long> onDropped) =>
        Live(() => _network.OpenGuardTunnel(blockIpv6, guardRoutes, onDropped));

    public UnitResult VerifyEngineTunnelInterface(string engineInterfaceName, string guardInterfaceName, string expectedIpv4Address)
    {
        if (_layout.IsSandbox)
        {
            return new ForbiddenError("Machine operations are disabled in the sandbox.");
        }

        return _network.VerifyEngineTunnelInterface(engineInterfaceName, guardInterfaceName, expectedIpv4Address);
    }

    public UnitResult VerifyEngineProxyListeners(int enginePid, int? httpPort, int? socksPort)
    {
        if (_layout.IsSandbox && _testEngine is null)
        {
            return new ForbiddenError("Engine execution disabled in sandbox.");
        }

        return _network.VerifyEngineProxyListeners(enginePid, httpPort, socksPort);
    }

    public Result<PrimaryGateways> ReadPrimaryGateways(string? guardInterfaceName, string? engineInterfaceName) =>
        Live(() => _network.ReadPrimaryGateways(guardInterfaceName, engineInterfaceName));

    public Result<ISessionDnsHandle> OpenSessionDns(string dnsTargetIpv4) =>
        Live(() => _network.OpenSessionDns(dnsTargetIpv4));

    public UnitResult ApplySystemProxy(int? httpPort, int? socksPort, IReadOnlyList<string> bypassHosts, long generation) =>
        Live(() =>
        {
            _network.ApplySystemProxy(httpPort, socksPort, bypassHosts, generation, _clock);
            return true;
        }).Bind(_ => UnitResult.Success());

    public Result<SystemProxyRestoreReport> RestoreSystemProxy()
    {
        if (!_files.Exists(_layout.SystemProxyJournalPath))
        {
            return new SystemProxyRestoreReport(0, [], []);
        }

        return Live(() => _network.RestoreSystemProxy(_clock));
    }

    private Result<T> Live<T>(Func<T> operation)
    {
        if (_layout.IsSandbox)
        {
            return new ForbiddenError("Machine operations are disabled in the sandbox.");
        }

        try
        {
            return operation();
        }
        catch (Exception ex) when (PrivateFiles.IsStorageFailure(ex) || ex is InvalidOperationException)
        {
            return new UnavailableError("The system operation could not be verified.");
        }
    }

    // SECURITY INVARIANT: INV-ENGINE-PINNED
    // Resolve exactly one canonical slot. Neither the request nor the current link supplies an arbitrary executable.
    public Result<EngineExecutable> ResolveEngineExecutable()
    {
        if (_testEngine is not null)
        {
            return _testEngine;
        }

        try
        {
            var state = _files.Read(_layout.EngineBinaryStatePath, RootJsonContext.Default.EngineBinaryDocument);
            var slot = _files.ReadLink(_layout.CurrentLinkPath);
            if (state is not { SchemaVersion: 1 } || state.SetAtUtc.Offset != TimeSpan.Zero ||
                EngineBinaryState.Create(state.Source, state.PinnedSha256Hex, state.VersionLabel, state.BundledVersionAtSet,
                    state.SetAtUtc).IsFailure || slot is null ||
                !ReleaseVersion.Parse(Path.GetFileName(slot)).TryGetValue(out var version) || !version.IsPublishable ||
                slot != RootLayout.PhysicalPath(_layout.ReleasesDir + "/" + version))
            {
                return new SecurityViolationError("Invalid engine state or release slot.");
            }

            var name = state.Source == EngineBinarySource.Bundled ? "mihomo" : "override-" + state.PinnedSha256Hex;
            return new EngineExecutable(slot + "/engine/" + name, state.PinnedSha256Hex);
        }
        catch (Exception ex) when (PrivateFiles.IsStorageFailure(ex))
        {
            return new UnavailableError("Engine selection unavailable.");
        }
    }

    public Result<string> VerifyEngineBinary(EngineExecutable engine) =>
        MihomoBinaryVerifier.Verify(engine.Path, engine.Sha256Hex, engine.SizeBytes);

    public ValueTask<UnitResult> ValidateConfigOfflineAsync(EngineExecutable engine, string stagedConfigPath,
        string expectedProviderRootPath, string geodataDir, CancellationToken ct)
    {
        if (_layout.IsSandbox && _testEngine is null)
        {
            return ValueTask.FromResult(UnitResult.Failure(new ForbiddenError("Engine execution disabled in sandbox.")));
        }

        PrepareAssets();
        return _validator.ValidateAsync(engine, stagedConfigPath, expectedProviderRootPath, geodataDir, ct);
    }

    // SECURITY INVARIANT: INV-NO-PRIV-DOWNLOADS
    // The validator reads geodata/ and the running engine resolves its private home. Neither follows links.
    private void PrepareAssets()
    {
        _files.EnsureDirectory(_layout.EngineHomeDir);
        foreach (var asset in MihomoGeodataCatalog.All)
        {
            var source = _layout.EngineGeodataDir + "/" + asset.StoredFileName;
            var homePath = _layout.EngineHomeDir + "/" + asset.EngineFileName;
            var alias = _layout.EngineGeodataDir + "/" + asset.EngineFileName;
            if (_files.Exists(source))
            {
                var bytes = _files.ReadFileBounded(source, MihomoGeodataCatalog.MaxAssetBytes);
                if (asset.EngineFileName != asset.StoredFileName)
                {
                    Materialize(alias, bytes);
                }

                Materialize(homePath, bytes);
            }
            else
            {
                // Never let an obsolete cache file satisfy the launcher's required-asset check.
                _files.DeleteFileNoFollow(homePath);
                if (asset.EngineFileName != asset.StoredFileName)
                {
                    _files.DeleteFileNoFollow(alias);
                }
            }
        }
    }

    private void Materialize(string path, byte[] bytes)
    {
        if (!_files.VerifyRegularFile(path) || !bytes.AsSpan().SequenceEqual(_files.ReadFileBounded(path, 64 * 1024 * 1024)))
        {
            _files.PlaceFileAtomically(path, bytes);
        }
    }

    public Result<int> StartEngineProcess(EngineExecutable engine, long generation)
    {
        if (_layout.IsSandbox && _testEngine is null)
        {
            return new ForbiddenError("Engine execution disabled in sandbox.");
        }

        try
        {
            // SECURITY INVARIANT: INV-ROOT-CLOSED-CONFIG
            // The launcher accepts a regular file only. Check the exact link and pin before making its private copy.
            var target = _files.ReadLink(_layout.ActiveConfigPath);
            var revision = RevisionStore.ParseRevision(Path.GetFileName(Path.GetDirectoryName(target)));
            if (revision == 0 || target != RootLayout.PhysicalPath(_layout.RevisionConfigPath(revision)))
            {
                return new SecurityViolationError("No verified active revision.");
            }

            var bytes = new RevisionStore(_layout, _files).ReadVerified(revision);
            PrepareAssets();
            _files.EnsureDirectory(Path.GetDirectoryName(_layout.EngineLogPath)!);
            _files.PlaceFileAtomically(_launchSnapshot, bytes);
            return _launcher.Start(engine, generation);
        }
        catch (Exception ex) when (PrivateFiles.IsStorageFailure(ex))
        {
            return new UnavailableError("Engine materialization failed.");
        }
    }

    public UnitResult SendSigTerm(int pid) => _launcher.SendSigTerm(pid);
    public UnitResult SendSigKill(int pid) => _launcher.SendSigKill(pid);

    public void Dispose()
    {
        if (_controller.IsValueCreated)
        {
            _controller.Value.Dispose();
        }
    }
}
