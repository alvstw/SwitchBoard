using SwitchBoard.Composition.Updates;
using SwitchBoard.Kernel;
using SwitchBoard.Machine.Abstractions;
using SwitchBoard.Machine.Application.Posture;
using SwitchBoard.Machine.Application.Tampering;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Domain.Tampering;
using SwitchBoard.Machine.Internal.Posture;
using SwitchBoard.Machine.Internal.Tampering;
using SwitchBoard.Machine.MacOS;
using SwitchBoard.Machine.MacOS.Tampering;
using SwitchBoard.Machine.Persistence;
using SwitchBoard.Network.Abstractions;
using SwitchBoard.Network.Application.Configuration;
using SwitchBoard.Network.Application.Connectivity;
using SwitchBoard.Network.Application.Engine;
using SwitchBoard.Network.Application.Routing;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Http;
using SwitchBoard.Network.Internal.Connectivity;
using SwitchBoard.Network.Internal.Engine;
using SwitchBoard.Network.MacOS;
using SwitchBoard.Network.Mihomo;
using SwitchBoard.Network.Mihomo.Importer;
using SwitchBoard.Network.Persistence;
using SwitchBoard.Platform.Abstractions;
using SwitchBoard.Platform.Application;
using SwitchBoard.Platform.Application.Access;
using SwitchBoard.Platform.Application.Audit;
using SwitchBoard.Platform.Application.Messaging;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Persistence;

namespace SwitchBoard.Composition;

internal sealed record SwitchBoardRuntimeOverrides(
    IRootSupervisorGateway? Supervisor = null,
    IExternalAssetFetcher? Fetcher = null,
    IDirectPathProbe? Probe = null,
    IRouteSurveyGateway? Routes = null,
    IPrimaryInterfaceObserver? Interfaces = null,
    IRunningMacOsVersionProvider? VersionProvider = null,
    IReadOnlyList<IProtectionSource>? PostureSources = null,
    IReadOnlyList<IWatchedSetSource>? WatchedSetSources = null,
    IUpdateFeedPort? UpdateFeed = null,
    IOutboundHostValidator? HostValidator = null);

/// <summary>Owns the unprivileged daemon's services, their shared state and periodic work.</summary>
public sealed class SwitchBoardRuntime : IAsyncDisposable
{
    private static readonly TimeSpan RetentionInterval = TimeSpan.FromHours(1);
    private static readonly TimeSpan InactiveTokenRetention = TimeSpan.FromDays(30);
    private readonly TimeProvider _clock;
    private readonly bool _enableBackgroundPolling;
    private readonly StoreMigrator _migrator;
    private readonly SqliteAccessTokenRepository _tokens;
    private readonly SqliteControlAuditRepository _audit;
    private readonly SqliteFsmTransitionStore _transitions;
    private readonly SqliteNetworkConfigStore _configuration;
    private readonly BrowserSessionService _sessions;
    private readonly NetworkMonitorHost _monitor;
    private readonly NetworkConfigHandlers _configHandlers;
    private readonly MachinePostureHost _posture;
    private readonly MachineTamperingHost _tampering;
    private readonly BoundedHttpsAssetFetcher? _ownedFetcher;
    private readonly HttpsDirectPathProbe? _ownedProbe;
    private readonly SignedReleaseFeedClient? _ownedUpdateFeed;
    private readonly SemaphoreSlim _lifecycle = new(1, 1);
    private readonly CancellationTokenSource _stop = new();
    private readonly Lazy<Task> _shutdown;
    private Task _polling = Task.CompletedTask;
    private bool _initialized;

    public IMessageBus Bus { get; }
    public IEventStreamHub Events { get; }
    public INetworkReadinessQuery NetworkReadiness { get; }
    public IMachineReadinessQuery MachineReadiness { get; }

    public static SwitchBoardRuntime Create(SwitchBoardRuntimeOptions options) => new(options, new());

    internal static SwitchBoardRuntime CreateForTesting(
        SwitchBoardRuntimeOptions options, SwitchBoardRuntimeOverrides overrides) => new(options, overrides);

    private SwitchBoardRuntime(SwitchBoardRuntimeOptions options, SwitchBoardRuntimeOverrides overrides)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(overrides);
        _clock = options.Clock ?? TimeProvider.System;
        _enableBackgroundPolling = options.EnableBackgroundPolling;
        _shutdown = new(StopAsync);
        var location = new StorageLocation(options.StoreFilePath);
        _migrator = new(location,
            [new PlatformStoreMigration(), new PlatformPreferencesMigration(), new NetworkStoreMigration(), new MachineStoreMigration()],
            _clock);
        _tokens = new(location, _clock);
        _audit = new(location, _clock);
        _transitions = new(location, _clock);
        var preferences = new SqliteUserPreferencesRepository(location);
        _sessions = new(_clock);
        Events = new EventStreamHub();

        var supervisor = overrides.Supervisor ?? new RootDaemonIpcClient(options.RootDaemonSocketPath, _clock);
        var anchor = supervisor as IAuditAnchorPort ?? new AuditAnchorBridge(supervisor);
        var auditRecorder = new AuditRecorder(_audit, anchor, _clock);
        var updateFeed = overrides.UpdateFeed ?? (_ownedUpdateFeed = new SignedReleaseFeedClient(
            options.StateDirectoryPath, _clock, requiredDownloadUrlPrefix: options.RequiredDownloadUrlPrefix));
        var builder = new StaticMessageBus.Builder(auditRecorder, Events)
            .RegisterPlatformHandlers(_tokens, _sessions, _transitions, preferences, updateFeed);

        var version = overrides.VersionProvider ?? new RunningMacOsVersionProvider();
        var sources = overrides.PostureSources ?? MacPostureSources.CreateDefaultSources(version);
        // Keep the same per-source gates even when a native read outlives its deadline.
        var scanner = new BoundedPostureScanner(sources, _clock, options.PosturePerSourceDeadline);
        _posture = new((_, _, token) => new(scanner.ScanAsync(token)), _transitions, Events, _clock, version, auditRecorder);
        _tampering = new(overrides.WatchedSetSources ?? MacTamperingSources.CreateAllSources(version), version,
            new SqliteMachineBaselineRepository(location), new RootBaselineAnchorBridge(supervisor), _transitions, Events, _clock, auditRecorder);
        var machine = new MachineHandlers(_posture, _tampering);
        MachineReadiness = machine;
        builder.RegisterHandler<GetMachinePostureQuery, MachinePostureDto>(machine.GetPostureAsync)
            .RegisterHandler<ScanMachinePostureCommand, MachinePostureDto>(machine.ScanPostureAsync)
            .RegisterHandler<GetMachineTamperingQuery, MachineTamperingDto>(machine.GetTamperingAsync)
            .RegisterHandler<GetWatchedSetMembersQuery, WatchedSetMembersDto>(machine.GetWatchedSetMembersAsync)
            .RegisterHandler<ScanMachineTamperingCommand, MachineTamperingDto>(machine.ScanTamperingAsync)
            .RegisterHandler<PrepareMachineTamperingApprovalCommand, PreparedBaselineApprovalDto>(machine.PrepareApprovalAsync);

        var interfaces = overrides.Interfaces ?? new MacPrimaryInterfaceObserver(_clock);
        var routes = overrides.Routes ?? new MacRouteTableReader(_clock);
        var probe = overrides.Probe ?? (_ownedProbe = new HttpsDirectPathProbe());
        var fetcher = overrides.Fetcher ?? (_ownedFetcher = new BoundedHttpsAssetFetcher(geodataStatus: async token =>
        {
            var status = await supervisor.GetGeodataStatusAsync(token);
            return status.Map<IReadOnlySet<GeodataKind>>(static entries => entries.Select(entry => entry.Kind).ToHashSet());
        }));
        _monitor = new(new SqliteRecoveryPolicyRepository(location), _transitions, Events,
            supervisor, routes, interfaces, probe, _clock, auditRecorder);
        _configuration = new(location, _clock);
        var assets = new SqliteMaterializedAssetRepository(location);
        var compiler = new MihomoConfigCompiler(new MihomoConfigVerifier());
        _configHandlers = new NetworkConfigHandlers(_configuration, compiler, assets, supervisor, _monitor,
            Events, _clock, options.ProviderRootPath, new MihomoConfigImporter(), auditRecorder);
        var engine = new EngineHandlers(_configHandlers, supervisor, _monitor, Events, _clock);
        NetworkReadiness = engine;
        var ownedInstallationRoot = Path.GetDirectoryName(Path.TrimEndingDirectorySeparator(Path.GetFullPath(options.StateDirectoryPath)));
        var network = new NetworkApplicationServices(_configHandlers,
            new AssetHandlers(_configuration, assets, fetcher, supervisor, _clock, options.StagingDirectoryPath,
                (kind, name, format) => ProviderFileName(options.ProviderRootPath, kind, name, format),
                new MacLocalAssetFileOpener(), ownedInstallationRoot, ScanRuleProviderForGeodata),
            engine, new RoutingHandlers(_configuration, supervisor, _monitor, Events, _clock,
                overrides.HostValidator ?? new DnsOutboundHostValidator()),
            new ConnectivityHandlers(_monitor, _configuration, supervisor, interfaces, _clock));
        network.RegisterHandlers(new NetworkHandlerRegistryAdapter(builder));
        Bus = builder.Build();
    }

    private static string ProviderFileName(string root, MaterializedAssetKind kind, string name, RuleSetFormat format)
    {
        var extension = format switch
        {
            RuleSetFormat.Structured => "yaml",
            RuleSetFormat.PlainText => "txt",
            _ => throw new ArgumentOutOfRangeException(nameof(format)),
        };
        return Path.GetFileName(MihomoConfigCompiler.BuildMaterializedProviderPath(
            root, kind == MaterializedAssetKind.ProxyProvider ? "proxy" : "rule", name, extension));
    }

    private static Result<IReadOnlyList<GeodataKind>> ScanRuleProviderForGeodata(
        string fileName, ReadOnlyMemory<byte> payload, bool geodataMode)
    {
        var verified = MihomoConfigVerifier.VerifyProviderPayload("rule", fileName, payload.Span);
        if (verified.IsFailure)
        {
            return verified.Error;
        }

        IReadOnlyList<GeodataKind> required = MihomoGeodataCatalog
            .RequiredAssetsForRuleProvider(fileName, payload.Span, geodataMode)
            .Select(static asset => asset.Kind)
            .ToArray();
        return Result.Success(required);
    }

    public bool ValidateCsrf(string sessionId, string providedCsrfToken) =>
        _sessions.ValidateCsrf(sessionId, providedCsrfToken);

    public async ValueTask<UnitResult> InitializeAsync(CancellationToken cancellationToken = default)
    {
        await _lifecycle.WaitAsync(cancellationToken);
        try
        {
            ObjectDisposedException.ThrowIf(_stop.IsCancellationRequested, this);
            if (_initialized) return UnitResult.Success();

            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _stop.Token);
            var token = linked.Token;
            var migration = await _migrator.MigrateAsync(token);
            if (migration.IsFailure) return migration;
            var hydrated = await _monitor.InitializeAsync(token);
            if (hydrated.IsFailure) return hydrated;

            var reconciled = await Bus.SendAsync(new ReconcileNetworkStartupCommand(), token);
            if (reconciled.IsFailure)
            {
                if (reconciled.Error.Code is not (ErrorCode.Unavailable or ErrorCode.Timeout)) return reconciled;
                // Startup can precede the first event subscriber. Never log the peer's error text.
                Console.Error.WriteLine($"Network startup reconciliation incomplete ({reconciled.Error.Code}).");
                Report("Network startup reconciliation", reconciled.Error);
            }

            await Task.WhenAll(PollRoutesAsync(token), ScanPostureAsync(token), ScanTamperingAsync(token));
            token.ThrowIfCancellationRequested();
            if (_enableBackgroundPolling)
            {
                _polling = Task.WhenAll(
                    RepeatAsync(NetworkMonitorHost.RouteInterval, PollRoutesAsync, _stop.Token),
                    RepeatAsync(NetworkMonitorHost.RouteInterval, PollHealthAsync, _stop.Token),
                    RepeatAsync(MachinePostureFsm.ScanInterval, ScanPostureAsync, _stop.Token),
                    RepeatAsync(MachineTamperingFsm.ScanInterval, ScanTamperingAsync, _stop.Token),
                    RepeatAsync(RetentionInterval, TrimAsync, _stop.Token));
            }
            _initialized = true;
            return UnitResult.Success();
        }
        finally { _lifecycle.Release(); }
    }

    public async ValueTask RunMaintenanceTickAsync(CancellationToken cancellationToken = default)
    {
        await _lifecycle.WaitAsync(cancellationToken);
        try
        {
            ObjectDisposedException.ThrowIf(_stop.IsCancellationRequested, this);
            if (!_initialized) throw new InvalidOperationException("Initialize the runtime before running maintenance.");

            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _stop.Token);
            var token = linked.Token;
            await Task.WhenAll(PollRoutesAsync(token), PollHealthAsync(token), ScanPostureAsync(token), ScanTamperingAsync(token));
            await TrimAsync(token);
        }
        finally { _lifecycle.Release(); }
    }

    private async Task RepeatAsync(TimeSpan interval, Func<CancellationToken, Task> tick, CancellationToken token)
    {
        // Wait from completion. A slow source cannot overlap its next poll or delay a different schedule.
        while (true)
        {
            await Task.Delay(interval, _clock, token);
            await tick(token);
        }
    }

    private async Task PollRoutesAsync(CancellationToken token)
    {
        var result = await _monitor.PollRoutesOnceAsync(token);
        if (result.IsFailure) Report("Route survey", result.Error);
    }

    private async Task PollHealthAsync(CancellationToken token)
    {
        var result = await _monitor.PollHealthOnceAsync(token);
        if (result.IsFailure) Report("Health poll", result.Error);
    }

    private async Task ScanPostureAsync(CancellationToken token)
    {
        var result = await _posture.TickAsync(token);
        if (result.IsFailure) Report("Posture scan", result.Error);
    }

    private async Task ScanTamperingAsync(CancellationToken token)
    {
        var result = await _tampering.TickAsync(token);
        if (result.IsFailure) Report("Tampering scan", result.Error);
    }

    private async Task TrimAsync(CancellationToken token)
    {
        var now = _clock.GetUtcNow();
        var tokens = await _tokens.TrimExpiredAndRevokedAsync(now - InactiveTokenRetention, token);
        if (tokens.IsFailure) Report("Access token retention", tokens.Error);
        var audit = await _audit.EnforceRetentionAsync(now, token);
        if (audit.IsFailure) Report("Audit retention", audit.Error);
        var transitions = await _transitions.TrimAsync(now, token);
        if (transitions.IsFailure) Report("Transition retention", transitions.Error);
        var history = await _configuration.PruneUnreferencedHistoryAndSecretsAsync(token);
        if (history.IsFailure) Report("Configuration retention", history.Error);
    }

    private void Report(string operation, Error error) =>
        Events.Publish(new("runtime.alert", AccessPermission.Administer, _clock.GetUtcNow(), $"{operation} failed ({error.Code})."));

    public ValueTask DisposeAsync() => new(_shutdown.Value);

    private async Task StopAsync()
    {
        await _stop.CancelAsync();
        await _lifecycle.WaitAsync();
        try
        {
            await _polling;
            await _configHandlers.DrainAsync();
        }
        catch (OperationCanceledException) when (_stop.IsCancellationRequested) { }
        finally
        {
            await _configHandlers.DrainAsync();
            _ownedFetcher?.Dispose();
            _ownedProbe?.Dispose();
            _ownedUpdateFeed?.Dispose();
            _stop.Dispose();
            _lifecycle.Release();
        }
    }

    private sealed class AuditAnchorBridge(IRootSupervisorGateway supervisor) : IAuditAnchorPort
    {
        public ValueTask<Result<(long Sequence, string DigestHex)?>> ReadTipAsync(CancellationToken cancellationToken) =>
            supervisor.ReadAuditTipAnchorAsync(cancellationToken);

        public ValueTask<UnitResult> AdvanceTipAsync(long sequence, string previousDigestHex, string entryDigestHex,
            CancellationToken cancellationToken) =>
            supervisor.AdvanceAuditTipAnchorAsync(sequence, previousDigestHex, entryDigestHex, cancellationToken);
    }
}
