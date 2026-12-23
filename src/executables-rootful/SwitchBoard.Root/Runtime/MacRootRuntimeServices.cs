using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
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
        _validator = new(clock, _layout.EngineDir);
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

    public async ValueTask<UnitResult> ValidateConfigOfflineAsync(EngineExecutable engine, string stagedConfigPath,
        string expectedProviderRootPath, string geodataDir, CancellationToken ct)
    {
        if (_layout.IsSandbox && _testEngine is null)
        {
            return new ForbiddenError("Engine execution disabled in sandbox.");
        }

        try
        {
            ct.ThrowIfCancellationRequested();
            _files.EnsureDirectory(_layout.EngineDir);
            await PrepareAssetsAsync(ct);
        }
        catch (Exception ex) when (PrivateFiles.IsStorageFailure(ex))
        {
            return new UnavailableError("Engine assets could not be verified.");
        }

        ct.ThrowIfCancellationRequested();
        var validated = await _validator.ValidateAsync(engine, stagedConfigPath, expectedProviderRootPath, geodataDir, ct);
        ct.ThrowIfCancellationRequested();
        return validated;
    }

    public Result<string?> ResolveVerifiedEngineDigestForGeodata()
    {
        if (_layout.IsSandbox && _testEngine is null)
        {
            return Result.Success<string?>(null);
        }

        var selected = ResolveEngineExecutable();
        if (!selected.TryGetValue(out var engine))
        {
            return selected.Error;
        }

        if (!VerifyEngineBinary(engine).TryGetValue(out var digest) || digest != engine.Sha256Hex)
        {
            return new SecurityViolationError("Engine binary verification failed.");
        }

        return Result.Success<string?>(engine.Sha256Hex);
    }

    // SECURITY INVARIANT: INV-NO-PRIV-DOWNLOADS
    // Verify staged geodata against the actual pinned mihomo binary inside a zero-network sandbox-exec jail
    // before atomic promotion so live engine verification can never reject promoted bytes and attempt a download.
    public async ValueTask<Result<string?>> ValidateStagedGeodataOfflineAsync(
        GeodataKind kind, ReadOnlyMemory<byte> verifiedBytes, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (_layout.IsSandbox && _testEngine is null)
        {
            return Result.Success<string?>(null);
        }

        if (MihomoGeodataCatalog.Find(kind) is not { } asset)
        {
            return new InvalidValueError("Unsupported geodata kind.");
        }

        var selected = ResolveEngineExecutable();
        if (!selected.TryGetValue(out var engine))
        {
            return selected.Error;
        }

        if (!VerifyEngineBinary(engine).TryGetValue(out var digest) || digest != engine.Sha256Hex)
        {
            return new SecurityViolationError("Engine binary verification failed.");
        }

        var geodataMode = kind == GeodataKind.GeoIp;
        var probeRule = kind switch
        {
            GeodataKind.CountryMmdb or GeodataKind.GeoIp => "GEOIP,CN,DIRECT",
            GeodataKind.GeoSite => "GEOSITE,cn,DIRECT",
            GeodataKind.AsnMmdb => "IP-ASN,13335,DIRECT",
            _ => throw new ArgumentOutOfRangeException(nameof(kind)),
        };

        var probeYaml = $"""
            mixed-port: 7890
            allow-lan: false
            bind-address: "127.0.0.1"
            mode: rule
            ipv6: false
            log-level: warning
            unified-delay: true
            tcp-concurrent: true
            keep-alive-interval: 30
            geodata-mode: {(geodataMode ? "true" : "false")}
            geo-auto-update: false
            rules:
              - "{probeRule}"
              - "MATCH,DIRECT"
            """;

        try
        {
            _files.EnsureDirectory(_layout.EngineDir);
            var scratch = _layout.EngineDir + "/geoval-" + Guid.NewGuid().ToString("N");
            try
            {
                _files.EnsureDirectory(scratch);

                var stagedAssetPath = scratch + "/" + asset.StoredFileName;
                _files.PlaceFileAtomically(stagedAssetPath, verifiedBytes.Span);

                var probeConfigPath = scratch + "/probe.yaml";
                _files.PlaceFileAtomically(probeConfigPath, System.Text.Encoding.UTF8.GetBytes(probeYaml));

                var validated = await _validator.ValidateAsync(
                    engine,
                    RootLayout.PhysicalPath(probeConfigPath),
                    _layout.EngineProvidersDir,
                    RootLayout.PhysicalPath(scratch),
                    ct);
                ct.ThrowIfCancellationRequested();
                return validated.IsSuccess
                    ? Result.Success<string?>(engine.Sha256Hex)
                    : new SecurityViolationError("Staged geodata asset failed offline engine verification.");
            }
            finally
            {
                _files.DeleteDirectoryRecursive(scratch);
            }
        }
        catch (Exception ex) when (PrivateFiles.IsStorageFailure(ex))
        {
            return new UnavailableError("Staged geodata could not be validated offline.");
        }
    }

    // SECURITY INVARIANT: INV-NO-PRIV-DOWNLOADS & INV-ROOT-CLOSED-CONFIG
    // Resolve active.yaml to its pinned regular revision file (never following arbitrary links), verify it matches
    // the exact expected revision and durable outcome (refusing unapproved Pending transitions), and re-verify all
    // required geodata across main config and referenced classical rule providers before live hot reload.
    public async ValueTask<UnitResult> VerifyActiveConfigAssetsAsync(
        long? expectedRevision = null, bool allowPendingTransition = false, CancellationToken ct = default)
    {
        try
        {
            ct.ThrowIfCancellationRequested();
            var store = new RevisionStore(_layout, _files);
            var outcome = store.ReadOutcome();
            var target = _files.ReadLink(_layout.ActiveConfigPath);
            var revision = RevisionStore.ParseRevision(Path.GetFileName(Path.GetDirectoryName(target)));
            if (revision == 0 || target != RootLayout.PhysicalPath(_layout.RevisionConfigPath(revision)))
            {
                return new SecurityViolationError("No verified active revision.");
            }

            if (!VerifyActiveRevisionMatchesOutcome(outcome, revision, expectedRevision, allowPendingTransition))
            {
                return new SecurityViolationError("Active revision pointer does not match the authorized revision.");
            }

            var bytes = store.ReadVerified(revision);
            await PrepareAssetsAsync(ct);
            ct.ThrowIfCancellationRequested();
            var yaml = System.Text.Encoding.UTF8.GetString(bytes);
            return MihomoOfflineValidator.VerifyRequiredGeodataInDirectory(
                yaml, _layout.EngineProvidersDir, _layout.EngineHomeDir, useEngineFileNames: true);
        }
        catch (Exception ex) when (PrivateFiles.IsStorageFailure(ex))
        {
            return new UnavailableError("Active configuration assets could not be verified.");
        }
    }

    // SECURITY INVARIANT: INV-NO-PRIV-DOWNLOADS
    // engine/geodata/ holds only canonical lowercase StoredFileName + receipts; engine/home/ holds EngineFileName.
    // Never write or delete EngineFileName aliases inside engine/geodata/ so case-insensitive APFS volumes cannot
    // delete the installed source file during cleanup.
    // Every materialized asset must match both structural checks and the engine-bound offline verification receipt
    // (or pass fresh sandbox-exec mihomo -t verification for the current pinned engine) before entering engine/home/.
    private async ValueTask PrepareAssetsAsync(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        _files.EnsureDirectory(_layout.EngineHomeDir);
        var engineDigestResult = ResolveVerifiedEngineDigestForGeodata();
        var engineUnavailable = engineDigestResult.IsFailure;
        var currentEngineDigest = engineDigestResult.IsSuccess ? engineDigestResult.Value : null;

        foreach (var asset in MihomoGeodataCatalog.All)
        {
            ct.ThrowIfCancellationRequested();
            var source = _layout.EngineGeodataDir + "/" + asset.StoredFileName;
            var homePath = _layout.EngineHomeDir + "/" + asset.EngineFileName;
            var receiptPath = StagedAssetPromoter.VerificationReceiptPath(_layout, asset);

            byte[]? bytes = null;
            if (!engineUnavailable)
            {
                try
                {
                    if (_files.Exists(source))
                    {
                        bytes = _files.ReadFileBounded(source, MihomoGeodataCatalog.MaxAssetBytes);
                    }
                }
                catch (Exception ex) when (PrivateFiles.IsStorageFailure(ex))
                {
                    bytes = null;
                }
            }

            if (bytes is not null)
            {
                if (MihomoGeodataCatalog.VerifyGeodataIntegrity(asset.Kind, bytes).IsSuccess)
                {
                    var engineVerified = true;
                    if (currentEngineDigest is not null)
                    {
                        var assetDigest = PrivateFiles.Digest(bytes);
                        if (!StagedAssetPromoter.HasValidVerificationReceipt(_layout, _files, asset, assetDigest, currentEngineDigest))
                        {
                            // Purge any unverified or stale home copy/receipt before offline recheck so cancellation
                            // mid-validation can never leave an unverified asset in engine/home/.
                            _files.DeleteFileNoFollow(homePath);
                            _files.DeleteFileNoFollow(receiptPath);
                            var recheck = await ValidateStagedGeodataOfflineAsync(asset.Kind, bytes, ct);
                            ct.ThrowIfCancellationRequested();
                            if (recheck.IsSuccess && string.Equals(recheck.Value, currentEngineDigest, StringComparison.Ordinal))
                            {
                                StagedAssetPromoter.WriteVerificationReceipt(_layout, _files, asset, assetDigest, currentEngineDigest);
                            }
                            else
                            {
                                engineVerified = false;
                            }
                        }
                    }

                    if (engineVerified)
                    {
                        Materialize(homePath, bytes);
                        continue;
                    }
                }
            }

            // Never let an obsolete, tampered, or unverified cache file satisfy the launcher's required-asset check.
            _files.DeleteFileNoFollow(homePath);
            _files.DeleteFileNoFollow(receiptPath);
        }
    }

    private static bool VerifyActiveRevisionMatchesOutcome(
        RevisionOutcomeRecord? outcome,
        long revision,
        long? expectedRevision,
        bool allowPendingTransition)
    {
        if (outcome is null || revision <= 0)
        {
            return false;
        }

        if (expectedRevision is { } required && (required <= 0 || revision != required))
        {
            return false;
        }

        if (outcome.LastOutcome == "Pending")
        {
            if (!allowPendingTransition || expectedRevision is null)
            {
                return false;
            }

            if (outcome.IsRollback)
            {
                return outcome.InFlightRevision is > 0 && revision == outcome.InFlightRevision.Value;
            }

            return (outcome.InFlightRevision is > 0 && revision == outcome.InFlightRevision.Value)
                || (outcome.ActiveRevision > 0 && revision == outcome.ActiveRevision);
        }

        return outcome.ActiveRevision > 0 && revision == outcome.ActiveRevision;
    }

    private void Materialize(string path, byte[] bytes)
    {
        if (!_files.VerifyRegularFile(path) || !bytes.AsSpan().SequenceEqual(_files.ReadFileBounded(path, MihomoGeodataCatalog.MaxAssetBytes)))
        {
            _files.PlaceFileAtomically(path, bytes);
        }
    }

    public async ValueTask<Result<int>> StartEngineProcessAsync(
        EngineExecutable engine, long generation, long? expectedRevision = null, bool allowPendingTransition = false, CancellationToken ct = default)
    {
        if (_layout.IsSandbox && _testEngine is null)
        {
            return new ForbiddenError("Engine execution disabled in sandbox.");
        }

        try
        {
            ct.ThrowIfCancellationRequested();
            // SECURITY INVARIANT: INV-ROOT-CLOSED-CONFIG & INV-NO-PRIV-DOWNLOADS
            // The launcher accepts a regular file only. Check the exact link, authorized revision, durable outcome,
            // pin, and required engine-verified geodata before making its private copy and starting the engine.
            var store = new RevisionStore(_layout, _files);
            var outcome = store.ReadOutcome();
            var target = _files.ReadLink(_layout.ActiveConfigPath);
            var revision = RevisionStore.ParseRevision(Path.GetFileName(Path.GetDirectoryName(target)));
            if (revision == 0 || target != RootLayout.PhysicalPath(_layout.RevisionConfigPath(revision)))
            {
                return new SecurityViolationError("No verified active revision.");
            }

            if (!VerifyActiveRevisionMatchesOutcome(outcome, revision, expectedRevision, allowPendingTransition))
            {
                return new SecurityViolationError("Active revision pointer does not match the authorized revision.");
            }

            var bytes = store.ReadVerified(revision);
            await PrepareAssetsAsync(ct);
            ct.ThrowIfCancellationRequested();
            var yaml = System.Text.Encoding.UTF8.GetString(bytes);
            var assetsCheck = MihomoOfflineValidator.VerifyRequiredGeodataInDirectory(
                yaml, _layout.EngineProvidersDir, _layout.EngineHomeDir, useEngineFileNames: true);
            if (assetsCheck.IsFailure)
            {
                return assetsCheck.Error;
            }

            ct.ThrowIfCancellationRequested();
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
