using SwitchBoard.Kernel;
using SwitchBoard.Network.Abstractions;
using SwitchBoard.Network.Application.Configuration;
using SwitchBoard.Network.Application.Connectivity;
using SwitchBoard.Network.Application.Routing;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Contracts.Routing;
using SwitchBoard.Network.Domain.Configuration;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Internal.Configuration;
using SwitchBoard.Network.Internal.Connectivity;
using SwitchBoard.Network.Internal.Engine;
using SwitchBoard.Network.MacOS;
using SwitchBoard.Network.Mihomo;
using SwitchBoard.Network.Persistence;
using SwitchBoard.Platform.Abstractions;
using SwitchBoard.Platform.Application.Messaging;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Persistence;
using static SwitchBoard.Platform.Contracts.Access.AccessPermission;

namespace SwitchBoard.Daemon.Tests;

public sealed class NetworkApplicationUnitTests : IDisposable
{
    private readonly TestClock _clock = new();
    private readonly EventStreamHub _events = new();
    private readonly Supervisor _supervisor = new();
    private readonly Observations _observations;
    private readonly StorageLocation _location;
    private readonly SqliteNetworkConfigStore _store;
    private readonly SqliteFsmTransitionStore _transitions;
    private readonly NetworkMonitorHost _monitor;
    private readonly ConnectivityHandlers _connectivity;
    private readonly NetworkConfigHandlers _config;
    private readonly RoutingHandlers _routing;
    private readonly ControlActionContext _context;
    private readonly string _root = $"/private/tmp/sbn-unit-{Guid.NewGuid():N}";

    public NetworkApplicationUnitTests()
    {
        _location = new(Path.Combine(_root, "data", "switchboard-3.db"));
        _store = new(_location, _clock);
        _transitions = new(_location, _clock);
        _observations = new(_clock);
        _monitor = NewMonitor();
        _connectivity = new(_monitor, _store, _supervisor, _observations, _clock);
        _config = new(_store, new MihomoConfigCompiler(new MihomoConfigVerifier()),
            new SqliteMaterializedAssetRepository(_location), _supervisor, _monitor, _events, _clock,
            Path.Combine(_root, "providers"));
        _routing = new(_store, _supervisor, _monitor, _events, _clock);
        _context = new(new(ActorKind.LocalOperator, "uid:501", Administer), "network-unit", _clock.GetUtcNow());
    }

    private NetworkMonitorHost NewMonitor() =>
        new(new SqliteRecoveryPolicyRepository(_location), _transitions, _events, _supervisor,
            _observations, _observations, _observations, _clock);

    private async Task InitializeAsync(RecoveryMode mode = RecoveryMode.Off)
    {
        Directory.CreateDirectory(_root, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        var migrator = new StoreMigrator(_location, [new PlatformStoreMigration(), new NetworkStoreMigration()], _clock);
        Assert.True((await migrator.MigrateAsync()).IsSuccess);
        if (mode != RecoveryMode.Off)
            Assert.Equal(mode, (await _connectivity.SetRecoveryModeAsync(new(mode, _context))).Value.Mode);
    }

    public void Dispose()
    {
        if (Directory.Exists(_root)) Directory.Delete(_root, recursive: true);
    }

    private async Task<RecoveryStatusDto> PollAsync(int seconds = 0)
    {
        _clock.Advance(TimeSpan.FromSeconds(seconds));
        Assert.True((await _monitor.PollHealthOnceAsync()).IsSuccess);
        return (await _monitor.GetSnapshotAsync()).Value;
    }

    [Fact]
    public async Task OffStillObservesAndCachesRoutesButSkipsHealthAndRecovery()
    {
        await InitializeAsync();
        _supervisor.Phase = EnginePhase.Crashed;
        var state = await PollAsync();
        Assert.Equal(RecoveryMode.Off, state.Mode);
        Assert.Equal(nameof(RecoveryPhase.Disabled), state.Phase);
        Assert.Equal(nameof(HealthPhase.Off), state.HealthPhase);
        Assert.Empty(state.Probes);
        Assert.Empty(_supervisor.Calls);
        Assert.Equal(0, _observations.DirectCalls);
        var first = (await _monitor.PollRoutesOnceAsync()).Value;
        Assert.Equal("en7", Assert.Single(first.Routes).InterfaceName);
        _clock.Advance(TimeSpan.FromSeconds(29));
        Assert.Equal(first, (await _monitor.PollRoutesOnceAsync()).Value);
        Assert.Equal(1, _observations.Surveys);
        _clock.Advance(TimeSpan.FromSeconds(1));
        Assert.True((await _monitor.PollRoutesOnceAsync()).IsSuccess);
        Assert.Equal(2, _observations.Surveys);
        Assert.Empty(_supervisor.Calls);
    }

    [Fact]
    public async Task OffStaysOffAcrossPlannedOpsAndModeTogglesSuppressInFlightMutations()
    {
        await InitializeAsync(RecoveryMode.Off);
        Assert.Equal(nameof(HealthPhase.Off), (await _monitor.GetSnapshotAsync()).Value.HealthPhase);

        var plannedWhileOff = await _monitor.PlannedAsync<bool>(false, async ct =>
        {
            Assert.Equal(nameof(HealthPhase.Off), (await _monitor.GetSnapshotAsync(ct)).Value.HealthPhase);
            return true;
        }, CancellationToken.None);
        Assert.True(plannedWhileOff.Value);
        Assert.Equal(nameof(HealthPhase.Off), (await _monitor.GetSnapshotAsync()).Value.HealthPhase);

        // Off -> Watch -> Healthy -> Off clears probe readings and returns HealthPhase to Off.
        Assert.True((await _connectivity.SetRecoveryModeAsync(new(RecoveryMode.Watch, _context))).IsSuccess);
        Assert.Equal(nameof(HealthPhase.Probing), (await _monitor.GetSnapshotAsync()).Value.HealthPhase);
        var healthy = await PollAsync();
        Assert.Equal(nameof(HealthPhase.Healthy), healthy.HealthPhase);
        Assert.NotEmpty(healthy.Probes);
        var turnedOff = (await _connectivity.SetRecoveryModeAsync(new(RecoveryMode.Off, _context))).Value;
        Assert.Equal(nameof(HealthPhase.Off), turnedOff.HealthPhase);
        Assert.Empty(turnedOff.Probes);

        // Switching Off -> Auto during an active PlannedAsync keeps probes suppressed until the planned op finishes.
        var duringPlanned = await _monitor.PlannedAsync<bool>(false, async ct =>
        {
            Assert.True((await _connectivity.SetRecoveryModeAsync(new(RecoveryMode.Auto, _context))).IsSuccess);
            Assert.Equal(nameof(HealthPhase.SuppressedForPlannedOp), (await _monitor.GetSnapshotAsync(ct)).Value.HealthPhase);
            var callsBefore = _observations.DirectCalls;
            Assert.True((await _monitor.PollHealthOnceAsync(ct)).IsSuccess);
            Assert.Equal(callsBefore, _observations.DirectCalls);
            return true;
        }, CancellationToken.None);
        Assert.True(duringPlanned.Value);
        Assert.Equal(nameof(HealthPhase.Probing), (await _monitor.GetSnapshotAsync()).Value.HealthPhase);
        Assert.Equal(nameof(HealthPhase.Healthy), (await PollAsync()).HealthPhase);
    }

    [Fact]
    public async Task WatchProposesRecoveryOnlyAfterSustainedControllerFailureAndNeverDispatches()
    {
        await InitializeAsync(RecoveryMode.Watch);
        Assert.Equal(nameof(HealthPhase.Healthy), (await PollAsync()).HealthPhase);
        _supervisor.ControllerDown = true;
        await PollAsync();
        await PollAsync(5);
        Assert.Null((await PollAsync(4)).LastFault);
        var fault = await PollAsync(1);
        Assert.Equal(nameof(HealthPhase.EngineUnreachable), fault.HealthPhase);
        Assert.Equal(fault.HealthPhase, fault.LastFault);
        Assert.Equal(nameof(RecoveryPhase.Watching), fault.Phase);
        Assert.Contains(new ProbeEvidenceDto("EngineController", "Down", 4, 0), fault.Probes);
        Assert.Contains(fault.Probes, p => p.Probe == "EngineProcess" && p.LastOutcome == "Up");
        Assert.Contains(fault.Probes, p => p.Probe == "DirectPath" && p.LastOutcome == "Up");
        Assert.Contains((await _transitions.QueryRecentAsync(RecoveryFsm.Name)).Value,
            row => row.Detail == "Proposed level 3 for EngineUnreachable.");
        _supervisor.ControllerDown = false;
        Assert.Equal(nameof(HealthPhase.EngineUnreachable), (await PollAsync()).HealthPhase);
        Assert.Equal(nameof(HealthPhase.Healthy), (await PollAsync()).HealthPhase);
        Assert.DoesNotContain("restart", _supervisor.Calls);
        Assert.Equal(0, fault.RecentActionCount);
    }

    [Fact]
    public async Task SteadyStatePollsSuppressDuplicateTransitionsWhileRecordingFailuresAndProposals()
    {
        await InitializeAsync(RecoveryMode.Watch);
        Assert.Equal(nameof(HealthPhase.Healthy), (await PollAsync()).HealthPhase);
        await PollAsync();
        await PollAsync();
        await PollAsync();
        await PollAsync();

        var steadyHealth = (await _transitions.QueryRecentAsync(NetworkHealthFsm.Name, 500)).Value;
        // Only the initial null -> Up reading per probe is recorded while healthy; polls 2-5 emit no repeat rows.
        Assert.Equal(3, steadyHealth.Count(row => row.Accepted && row.FromState == "Healthy" && row.ToState == "Healthy"));
        Assert.DoesNotContain(steadyHealth, row => row.Detail is not null && row.Detail.Contains("(ok 2)", StringComparison.Ordinal));
        var steadyRecovery = (await _transitions.QueryRecentAsync(RecoveryFsm.Name, 500)).Value;
        Assert.True(steadyRecovery.Count(row => row.Accepted && row.EventName == "RecoveryDiagnosisSettled") <= 1);

        _supervisor.ControllerDown = true;
        await PollAsync();
        await PollAsync(5);
        await PollAsync(5);

        var healthRows = (await _transitions.QueryRecentAsync(NetworkHealthFsm.Name, 500)).Value;
        Assert.Contains(healthRows, row => row.Detail is not null && row.Detail.Contains("EngineController=Down", StringComparison.Ordinal));
        var recoveryRows = (await _transitions.QueryRecentAsync(RecoveryFsm.Name, 500)).Value;
        Assert.Contains(recoveryRows, row => row.Detail == "Proposed level 3 for EngineUnreachable.");
    }

    [Fact]
    public async Task WatchTreatsSimultaneousLinkPathAndProcessFailuresAsInconclusive()
    {
        await InitializeAsync(RecoveryMode.Watch);
        _observations.LinkUp = false;
        _observations.Path = ProbeOutcome.Down;
        _supervisor.Phase = EnginePhase.Crashed;
        Assert.Equal(nameof(HealthPhase.EngineUnreachable), (await PollAsync()).HealthPhase);
        await PollAsync(5);
        var uncertain = await PollAsync(5);
        Assert.Equal(nameof(HealthPhase.MonitorInconclusive), uncertain.HealthPhase);
        Assert.Equal(["LinkPrimary", "DirectPath", "EngineProcess"], uncertain.Probes.Select(p => p.Probe));
        Assert.All(uncertain.Probes, p => Assert.Equal(3, p.ConsecutiveFailures));
        Assert.Equal(0, uncertain.RecentActionCount);
        Assert.DoesNotContain("restart", _supervisor.Calls);
    }

    [Fact]
    public async Task AutoDoesNotEscalateAnUpstreamOutageWithAHealthyEngine()
    {
        await InitializeAsync(RecoveryMode.Auto);
        _observations.Path = ProbeOutcome.Down;
        await PollAsync();
        await PollAsync(5);
        var outage = await PollAsync(5);
        Assert.Equal(nameof(HealthPhase.DirectPathDown), outage.HealthPhase);
        Assert.Equal(nameof(RecoveryPhase.Armed), outage.Phase);
        Assert.Contains(new ProbeEvidenceDto("DirectPath", "Down", 3, 0), outage.Probes);
        Assert.Equal(0, outage.RecentActionCount);
        Assert.DoesNotContain("restart", _supervisor.Calls);
    }

    [Fact]
    public async Task AutoWaitsForTheCurrentDirectProbeBeforeRestartingACrashedEngine()
    {
        await InitializeAsync(RecoveryMode.Auto);
        _supervisor.Phase = EnginePhase.Crashed;
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var pending = _observations.HoldDirectProbe();
        var poll = _monitor.PollHealthOnceAsync(timeout.Token).AsTask();
        await _observations.Entered.Task.WaitAsync(timeout.Token);
        Assert.DoesNotContain("restart", _supervisor.Calls);
        pending.SetResult(ProbeOutcome.Up);
        Assert.True((await poll.WaitAsync(timeout.Token)).IsSuccess);
        Assert.Equal(["status", "restart"], _supervisor.Calls);
        var state = (await _monitor.GetSnapshotAsync()).Value;
        Assert.Equal(nameof(RecoveryPhase.VerifyingRecovery), state.Phase);
        Assert.Equal(1, state.RecentActionCount);
        Assert.Equal(3, state.EscalationLevel);
    }

    [Fact]
    public async Task AFailedRestartTripsTheCircuitImmediatelyAndPreventsAnotherAttempt()
    {
        await InitializeAsync(RecoveryMode.Auto);
        _supervisor.Phase = EnginePhase.Crashed;
        _supervisor.RestartFails = true;
        var failure = await PollAsync();
        Assert.True(failure.CircuitTripped);
        Assert.Equal(nameof(RecoveryPhase.CircuitOpen), failure.Phase);
        Assert.Equal(1, failure.RecentActionCount);
        Assert.True((await PollAsync(30)).CircuitTripped);
        Assert.Single(_supervisor.Calls, call => call == "restart");
    }

    [Fact]
    public async Task FourthCrashInTheWindowTripsADurableCircuitUntilExplicitReset()
    {
        await InitializeAsync(RecoveryMode.Auto);
        for (var attempt = 1; attempt <= 3; attempt++)
        {
            _supervisor.Phase = EnginePhase.Crashed;
            var restart = await PollAsync(30);
            Assert.Equal(nameof(RecoveryPhase.VerifyingRecovery), restart.Phase);
            Assert.Equal(attempt, restart.RecentActionCount);
            _supervisor.Phase = EnginePhase.Running;
            await PollAsync(1);
            Assert.Equal(nameof(RecoveryPhase.Cooldown), (await PollAsync(1)).Phase);
        }
        _supervisor.Phase = EnginePhase.Crashed;
        var tripped = await PollAsync(30);
        Assert.True(tripped.CircuitTripped);
        Assert.Equal(nameof(RecoveryPhase.CircuitOpen), tripped.Phase);
        Assert.True((await NewMonitor().GetSnapshotAsync()).Value.CircuitTripped);
        await PollAsync(1);
        Assert.Equal(3, _supervisor.Calls.Count(call => call == "restart"));
        var reset = (await _connectivity.ResetRecoveryCircuitAsync(new(_context))).Value;
        Assert.False(reset.CircuitTripped);
        Assert.Equal(nameof(RecoveryPhase.Armed), reset.Phase);
        Assert.Equal(0, reset.EscalationLevel);
        Assert.Equal(0, reset.RecentActionCount);
        var restored = (await NewMonitor().GetSnapshotAsync()).Value;
        Assert.False(restored.CircuitTripped);
        Assert.Equal(0, restored.RecentActionCount);
        Assert.Equal(1, (await PollAsync()).RecentActionCount);
        Assert.Equal(4, _supervisor.Calls.Count(call => call == "restart"));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task PlannedMutationSuppressesNewPollsAndDiscardsAnOlderProbeRound(bool configuration)
    {
        await InitializeAsync(RecoveryMode.Auto);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        _supervisor.Phase = EnginePhase.Crashed;
        var pending = _observations.HoldDirectProbe();
        var earlier = _monitor.PollHealthOnceAsync(timeout.Token).AsTask();
        await _observations.Entered.Task.WaitAsync(timeout.Token);
        var result = await _monitor.PlannedAsync<bool>(configuration, async ct =>
        {
            Assert.Equal(nameof(HealthPhase.SuppressedForPlannedOp), (await _monitor.GetSnapshotAsync(ct)).Value.HealthPhase);
            pending.SetResult(ProbeOutcome.Up);
            Assert.True((await earlier.WaitAsync(ct)).IsSuccess);
            Assert.True((await _monitor.PollHealthOnceAsync(ct)).IsSuccess);
            Assert.Equal(1, _observations.DirectCalls);
            Assert.Empty((await _monitor.GetSnapshotAsync(ct)).Value.Probes);
            return true;
        }, timeout.Token);
        Assert.True(result.Value);
        Assert.DoesNotContain("restart", _supervisor.Calls);
        Assert.Equal(nameof(HealthPhase.Probing), (await _monitor.GetSnapshotAsync()).Value.HealthPhase);
        _supervisor.Phase = EnginePhase.Running;
        Assert.Equal(nameof(HealthPhase.Healthy), (await PollAsync()).HealthPhase);
        Assert.Equal(2, _observations.DirectCalls);
    }

    [Fact]
    public async Task ReplayReturnsTheOriginalOperationAndRejectsAChangedPayloadWithoutResubmission()
    {
        await InitializeAsync();
        var command = Candidate() with { ClientRequestKey = "request-one", ExpectedActiveRevision = 0 };
        var first = await CommitAsync(command);
        var replay = await CommitAsync(command);
        Assert.NotEqual(Guid.Empty, first.OperationId);
        Assert.Equal(first.OperationId, replay.OperationId);
        Assert.Equal(first.CandidateRevision, replay.CandidateRevision);
        var changed = command with { CanonicalSnapshotJson = Candidate(ExitProtocol.Http).CanonicalSnapshotJson };
        var conflict = await _config.ApplyConfigAsync(changed);
        Assert.IsType<ConflictError>(conflict.Error);
        Assert.Contains("request key", conflict.Error.Message);
        Assert.Equal(1, _supervisor.Submissions);
        Assert.Single((await _store.ListRevisionsAsync(10)).Value);
    }

    [Fact]
    public async Task StaleBaseRevisionIsRejectedBeforeStaging()
    {
        await InitializeAsync();
        var first = await CommitAsync(Candidate());
        var stale = await _config.ApplyConfigAsync(Candidate() with { ExpectedActiveRevision = 0 });
        Assert.IsType<ConflictError>(stale.Error);
        Assert.Contains($"currentActiveRevision={first.ActiveRevision}", stale.Error.Message);
        Assert.Equal(first.ActiveRevision, (await _store.GetRevisionStateAsync()).Value.LastRevisionNumber);
        Assert.Equal(1, _supervisor.Submissions);
    }

    [Fact]
    public async Task OversizedTransportPreCheckPreventsStagingAndDefinitivePreStageRefusalRetiresPendingOperation()
    {
        await InitializeAsync();

        // 1. Real RootDaemonIpcClient transport-size check accepts normal snapshot and rejects > 4 MiB framed request.
        var ipcClient = new RootDaemonIpcClient("/tmp/unused-root-daemon.sock");
        var normal = Candidate();
        Assert.True(ipcClient.ValidateRevisionTransportSize(normal.CanonicalSnapshotJson, null).IsSuccess);
        var oversizedSnapshot = new string('a', 4 * 1024 * 1024);
        Assert.IsType<InvalidValueError>(ipcClient.ValidateRevisionTransportSize(oversizedSnapshot, null).Error);

        // 2. Pre-stage transport-size refusal prevents staging any Pending operation in SQLite.
        _supervisor.TransportSizeFailure = new InvalidValueError("Encoded configuration exceeds the 4 MiB Root IPC frame limit.");
        var preview = (await _config.ValidateConfigAsync(new(normal.CanonicalSnapshotJson))).Value;
        Assert.False(preview.Valid);
        Assert.Contains("4 MiB", Assert.Single(preview.Errors), StringComparison.Ordinal);

        var oversizedApply = await _config.ApplyConfigAsync(normal);
        Assert.IsType<InvalidValueError>(oversizedApply.Error);
        Assert.Equal(0, _supervisor.Submissions);
        Assert.Empty((await _store.ListRevisionsAsync(10)).Value);
        Assert.Empty((await _store.ListPendingOperationsAsync()).Value);

        // 3. Subsequent valid apply succeeds cleanly once transport size is within bounds.
        _supervisor.TransportSizeFailure = null;
        var committed = await CommitAsync(normal);
        Assert.Equal(1, committed.ActiveRevision);

        // 4. Definitive pre-stage refusal from Root retires local staged operation as Rejected so next apply is not blocked.
        _supervisor.SubmitFailure = new ValidationFailedError("Root rejected candidate before staging.");
        var rejected = await _config.ApplyConfigAsync(Candidate() with { ExpectedActiveRevision = 1 });
        Assert.IsType<ValidationFailedError>(rejected.Error);
        Assert.Empty((await _store.ListPendingOperationsAsync()).Value);

        _supervisor.SubmitFailure = null;
        var next = await CommitAsync(Candidate() with { ExpectedActiveRevision = 1 });
        Assert.Equal(3, next.ActiveRevision);

        // 5. Transient transport failure preserves durable Pending operation for startup reconciliation (INV-CONFIG-DURABLE-RECONCILE).
        _supervisor.SubmitFailure = new UnavailableError("Transient Root IPC disconnect.");
        var transient = await _config.ApplyConfigAsync(Candidate() with { ExpectedActiveRevision = 3 });
        Assert.IsType<UnavailableError>(transient.Error);
        Assert.Single((await _store.ListPendingOperationsAsync()).Value);
    }

    [Theory]
    [InlineData(ExitProtocol.Socks5)]
    [InlineData(ExitProtocol.Http)]
    public async Task KeepPreservesTheVersionReplaceRotatesAndRemoveDetachesAnOptionalSecret(ExitProtocol protocol)
    {
        await InitializeAsync();
        var command = Candidate(protocol);
        var owner = CanonicalConfigJsonCodec.Deserialize(command.CanonicalSnapshotJson).Value.Exits[0].Id;
        async Task<SecretReference?> ChangeAsync(SecretChangeAction action, string? payload = null)
        {
            await CommitAsync(command with { SecretChanges = [new(SecretOwnerKind.Exit, owner, action, payload)] });
            return (await _store.LoadActiveAsync()).Value!.Exits.Single(e => e.Id == owner).SecretRef;
        }

        string Encode(string raw) => ExitSecretEnvelopeCodec.Encode(ExitSecretMaterial.Create(protocol, raw).Value);
        var secretA = Encode("fixture-a");
        var secretB = Encode("fixture-b");
        var first = await ChangeAsync(SecretChangeAction.Replace, secretA);
        Assert.NotNull(first);
        Assert.Equal(first, await ChangeAsync(SecretChangeAction.Keep));
        var next = await ChangeAsync(SecretChangeAction.Replace, secretB);
        Assert.NotNull(next);
        Assert.NotEqual(first, next);
        var stored = (await _store.LoadSecretsForReferencesAsync([
            new SecretOwnerLookup(first.Value, SecretOwnerKind.Exit, owner),
            new SecretOwnerLookup(next.Value, SecretOwnerKind.Exit, owner),
        ])).Value;
        Assert.Equal(secretA, stored[first.Value]);
        Assert.Equal(secretB, stored[next.Value]);
        Assert.Null(await ChangeAsync(SecretChangeAction.Remove));

        // Cross-owner validation oracle check: another exit referencing owner's active or rotated secret must fail.
        var otherExit = ExitSpec.Create(EntityId.NewGuidV7(_clock), ProxyName.Create("Other").Value,
            ExitProtocol.Shadowsocks, HostEndpoint.Create("other.example.test").Value, ListenPort.Create(8388).Value,
            true, false, ShadowsocksExitOptions.Create("aes-256-gcm").Value, first.Value).Value;
        var forgedConfig = NetworkConfiguration.Create(TrafficSettings.CreateDefault(),
            BasicEngineSettings.CreateDefault(), EngineProfileSettings.CreateDefault(), TunnelSettings.CreateDefault(),
            DnsSettings.CreateDefault(), SnifferSettings.CreateDefault(), [otherExit], [], [], [], [], _clock).Value;
        var forgedSnapshot = CanonicalConfigJsonCodec.Serialize(forgedConfig);
        var forgedValidation = (await _config.ValidateConfigAsync(new(forgedSnapshot))).Value;
        Assert.False(forgedValidation.Valid);
        Assert.Null(forgedValidation.CompiledSha256Hex);
        Assert.NotEmpty(forgedValidation.Errors);
    }

    [Theory]
    [InlineData(ExitProtocol.Shadowsocks)]
    [InlineData(ExitProtocol.Trojan)]
    [InlineData(ExitProtocol.VMess)]
    [InlineData(ExitProtocol.VLess)]
    [InlineData(ExitProtocol.Hysteria2)]
    [InlineData(ExitProtocol.WireGuard)]
    [InlineData(ExitProtocol.Tuic)]
    public async Task RequiredExitRefusesOmissionKeepWithoutAnActiveSecretAndRemoval(ExitProtocol protocol)
    {
        await InitializeAsync();
        var command = Candidate(protocol);
        var owner = CanonicalConfigJsonCodec.Deserialize(command.CanonicalSnapshotJson).Value.Exits[0].Id;
        var preview = (await _config.ValidateConfigAsync(new(command.CanonicalSnapshotJson, SecretChanges: []))).Value;
        Assert.False(preview.Valid);
        var omitted = await _config.ApplyConfigAsync(command with { SecretChanges = [] });
        Assert.IsType<InvalidValueError>(omitted.Error);
        Assert.Equal("This owner requires a secret.", omitted.Error.Message);
        Assert.Equal(omitted.Error.Message, Assert.Single(preview.Errors));
        var keep = new SecretChangeDto(SecretOwnerKind.Exit, owner, SecretChangeAction.Keep);
        var missing = await _config.ApplyConfigAsync(command with { SecretChanges = [keep] });
        Assert.IsType<InvalidValueError>(missing.Error);
        Assert.Equal("No active secret to retain.", missing.Error.Message);
        var encoded = ExitSecretEnvelopeCodec.Encode(ExitSecretMaterial.Create(protocol, "fixture").Value);
        await CommitAsync(command with
        {
            SecretChanges = [keep with { Action = SecretChangeAction.Replace, PayloadJson = encoded }]
        });
        var remove = await _config.ApplyConfigAsync(command with
        {
            SecretChanges = [keep with { Action = SecretChangeAction.Remove }]
        });
        Assert.IsType<InvalidValueError>(remove.Error);
        Assert.Equal("This owner requires a secret.", remove.Error.Message);
        Assert.NotNull((await _store.LoadActiveAsync()).Value!.Exits.Single(e => e.Id == owner).SecretRef);
        Assert.Equal(1, _supervisor.Submissions);
    }

    [Theory]
    [InlineData(RuleKind.GeoSite, GeodataKind.GeoSite)]
    [InlineData(RuleKind.GeoIp, GeodataKind.CountryMmdb)]
    [InlineData(RuleKind.GeoIp, GeodataKind.GeoIp)]
    public async Task MissingGeodataInvalidatesPreviewAndPreventsStaging(RuleKind rule, GeodataKind expected)
    {
        await InitializeAsync();
        var command = Candidate(predicate: rule, geodataMode: expected == GeodataKind.GeoIp);
        var preview = (await _config.ValidateConfigAsync(new(command.CanonicalSnapshotJson))).Value;
        Assert.False(preview.Valid);
        Assert.Null(preview.CompiledSha256Hex);
        var applied = await _config.ApplyConfigAsync(command);
        var failure = Assert.IsType<GeodataRequiredError>(applied.Error);
        Assert.Equal(expected, Assert.Single(failure.MissingKinds));
        Assert.Equal(failure.Message, Assert.Single(preview.Errors));
        Assert.Empty((await _store.ListRevisionsAsync(10)).Value);
        Assert.Equal(0, _supervisor.Submissions);
    }

    [Theory]
    [InlineData(Observe)]
    [InlineData(Operate)]
    public async Task EveryRedactedPagePreservesTheWholeGraphAndCountsAcrossTheSnapshot(AccessPermission permission)
    {
        await InitializeAsync();
        await CommitAsync(Candidate());
        var full = (await _routing.GetRoutingMapAsync(new(Administer))).Value;
        var group = Assert.Single(full.Groups);
        var east = Assert.Single(full.Destinations, d => d.ServerHost == "east.example.test");
        var west = Assert.Single(full.Destinations, d => d.ServerHost == "west.example.test");
        Assert.Equal(west.Id, group.SelectedRef);
        Assert.Equal(5, full.TotalRuleCount);
        Assert.Equal([group.Id, east.Id, west.Id, group.Id, "DIRECT"], full.Rules.Select(r => r.TargetRef));
        Assert.Equal(new Dictionary<string, int> { [west.Id] = 3, [east.Id] = 1, ["DIRECT"] = 1 }, full.DestinationCounts);
        string? cursor = null;
        foreach (var offset in new[] { 0, 2, 4 })
        {
            var page = (await _routing.GetRoutingMapAsync(new(permission, cursor, 2))).Value;
            Assert.Equal(full.SnapshotId, page.SnapshotId);
            Assert.Equal(5, page.TotalRuleCount);
            Assert.Equal(offset == 4 ? 1 : 2, page.ReturnedRuleCount);
            Assert.Equal(full.DestinationCounts, page.DestinationCounts);
            Assert.Equal(full.Rules.Skip(offset).Take(2).Select(r => (r.RuleIndex, r.TargetRef, r.TargetKind)),
                page.Rules.Select(r => (r.RuleIndex, r.TargetRef, r.TargetKind)));
            Assert.All(page.Rules, r =>
            {
                Assert.Equal("restricted", r.MatcherSummary);
                Assert.Null(r.Kind);
                Assert.Null(r.MatchValue);
            });
            var groupEntry = Assert.Single(page.Groups);
            Assert.Equal(group.Label, groupEntry.Label);
            Assert.Equal(group.MemberRefs, groupEntry.MemberRefs);
            Assert.Equal(group.SelectedRef, groupEntry.SelectedRef);
            Assert.Equal(group.NestedChain, groupEntry.NestedChain);
            Assert.Equal(full.Destinations.Select(d => (d.Id, d.Label, d.Kind, d.ReferringRuleCount)),
                page.Destinations.Select(d => (d.Id, d.Label, d.Kind, d.ReferringRuleCount)));
            Assert.All(page.Destinations, d =>
            {
                Assert.False(string.IsNullOrWhiteSpace(d.Label));
                Assert.Null(d.ServerHost);
                Assert.Null(d.Port);
                Assert.Null(d.Protocol);
                Assert.Equal(full.DestinationCounts.GetValueOrDefault(d.Id), d.ReferringRuleCount);
            });
            cursor = page.NextCursor;
            Assert.Equal(offset < 4, page.Truncated);
            Assert.Equal(page.Truncated, cursor is not null);
        }
    }

    private const string TestUrl = "https://check.example.test/ping";

    [Theory]
    [InlineData("East", "https://127.0.0.1", 500)]
    [InlineData("East", "https://localhost", 500)]
    [InlineData("East", "https://[::1]", 500)]
    [InlineData("East", "http://check.example.test", 500)]
    [InlineData("DIRECT", TestUrl, 500)]
    [InlineData("REJECT", TestUrl, 500)]
    [InlineData("../East", TestUrl, 500)]
    [InlineData("..\\East", TestUrl, 500)]
    [InlineData("East/West", TestUrl, 500)]
    [InlineData(".", TestUrl, 500)]
    [InlineData("East", TestUrl, 499)]
    [InlineData("East", TestUrl, 10001)]
    public async Task InvalidDelayRequestsNeverReachTheSupervisor(string exit, string url, int timeout)
    {
        var result = await _routing.TestExitDelayAsync(new(exit, url, timeout));
        Assert.IsType<InvalidValueError>(result.Error);
        Assert.Empty(_supervisor.Delays);
    }

    [Theory]
    [InlineData(500)]
    [InlineData(10000)]
    public async Task DelayTimeoutBoundsAreInclusive(int timeout)
    {
        Assert.Equal(42, (await _routing.TestExitDelayAsync(new("East", TestUrl, timeout))).Value);
        Assert.Equal(("East", TestUrl, TimeSpan.FromMilliseconds(timeout)), Assert.Single(_supervisor.Delays));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AcknowledgedSelectionPausesAutoEvenWhenReadbackDisagrees(bool confirmed)
    {
        await InitializeAsync(RecoveryMode.Auto);
        await CommitAsync(Candidate());
        var page = (await _routing.GetRoutingMapAsync(new(Administer, Limit: 1))).Value;
        Assert.NotNull(page.NextCursor);
        _supervisor.ConfirmSelection = confirmed;
        _supervisor.Calls.Clear();
        var result = await _routing.SelectProxyDetailedAsync(new("Work", "East", _context));
        Assert.Equal(["select:Work/East", "readback"], _supervisor.Calls);
        if (confirmed)
        {
            Assert.Equal("East", result.Value.SelectedProxy);
            Assert.Equal(RoutingSelectionSource.Observed, result.Value.SelectionSource);
            Assert.Equal(_clock.GetUtcNow(), result.Value.ObservedAtUtc);
            Assert.Equal(_clock.GetUtcNow().AddMinutes(2), result.Value.ManualOverridePauseUntilUtc);
        }
        else Assert.IsType<ConflictError>(result.Error);
        Assert.IsType<ConflictError>((await _routing.GetRoutingMapAsync(new(Administer, page.NextCursor, 1))).Error);
        _supervisor.Phase = EnginePhase.Crashed;
        Assert.Equal(nameof(RecoveryPhase.Cooldown), (await PollAsync(119)).Phase);
        Assert.DoesNotContain("restart", _supervisor.Calls);
        Assert.Equal(nameof(RecoveryPhase.VerifyingRecovery), (await PollAsync(1)).Phase);
        Assert.Contains("restart", _supervisor.Calls);
    }

    [Fact]
    public async Task RetainingExitSecretRejectsServerPortProtocolOrTlsMutationAcrossValidateAndApply()
    {
        await InitializeAsync();
        var exitId = EntityId.NewGuidV7(_clock);
        var groupId = EntityId.NewGuidV7(_clock);

        string BuildSnapshot(string name, ExitProtocol protocol, string host, int port, bool udp, bool excludeFromAutoProbe,
            ExitProtocolOptions options, SecretReference? secretRef = null)
        {
            var exit = ExitSpec.Create(exitId, ProxyName.Create(name).Value, protocol,
                HostEndpoint.Create(host).Value, ListenPort.Create(port).Value, udp, excludeFromAutoProbe,
                options, secretRef).Value;
            var group = ProxyGroupSpec.Create(groupId, GroupName.Create("Work").Value,
                ProxyGroupKind.Select, [exit.Name], []).Value;
            var config = NetworkConfiguration.Create(TrafficSettings.CreateDefault(), BasicEngineSettings.CreateDefault(),
                EngineProfileSettings.CreateDefault(), TunnelSettings.CreateDefault(), DnsSettings.CreateDefault(),
                SnifferSettings.CreateDefault(), [exit], [], [], [group],
                [LeafRoutingRule.CreateMatch(group.Name.ToProxyName()).Value], _clock).Value;
            return CanonicalConfigJsonCodec.Serialize(config);
        }

        var initialOptions = TrojanExitOptions.Create(sni: "edge.example.test", alpn: ["h2"], skipCertVerify: false).Value;
        var initialSnapshot = BuildSnapshot("Edge", ExitProtocol.Trojan, "203.0.113.10", 443, true, false, initialOptions);
        var initialSecret = ExitSecretEnvelopeCodec.Encode(ExitSecretMaterial.Create(ExitProtocol.Trojan, "synthetic-trojan-secret").Value);
        var initialChange = new SecretChangeDto(SecretOwnerKind.Exit, exitId, SecretChangeAction.Replace, initialSecret);
        var committed = await CommitAsync(new(initialSnapshot, "Initial secret exit", _context, SecretChanges: [initialChange]));
        Assert.Equal(1, committed.ActiveRevision);
        var activeSecretRef = (await _store.LoadActiveAsync()).Value!.Exits.Single().SecretRef;
        Assert.NotNull(activeSecretRef);

        var keepChange = new SecretChangeDto(SecretOwnerKind.Exit, exitId, SecretChangeAction.Keep);

        // Mutating ServerHost, Port, Protocol, SkipCertVerify, Sni, Alpn, or Transport while retaining secret must fail closed.
        (string WithNoRef, string WithActiveRef)[] hostilePairs =
        [
            (BuildSnapshot("Edge", ExitProtocol.Trojan, "198.51.100.99", 443, true, false, initialOptions),
             BuildSnapshot("Edge", ExitProtocol.Trojan, "198.51.100.99", 443, true, false, initialOptions, activeSecretRef)),
            (BuildSnapshot("Edge", ExitProtocol.Trojan, "203.0.113.10", 8443, true, false, initialOptions),
             BuildSnapshot("Edge", ExitProtocol.Trojan, "203.0.113.10", 8443, true, false, initialOptions, activeSecretRef)),
            (BuildSnapshot("Edge", ExitProtocol.Hysteria2, "203.0.113.10", 443, true, false, Hysteria2ExitOptions.Create(sni: "edge.example.test").Value),
             BuildSnapshot("Edge", ExitProtocol.Hysteria2, "203.0.113.10", 443, true, false, Hysteria2ExitOptions.Create(sni: "edge.example.test").Value, activeSecretRef)),
            (BuildSnapshot("Edge", ExitProtocol.Trojan, "203.0.113.10", 443, true, false,
                TrojanExitOptions.Create(sni: "edge.example.test", alpn: ["h2"], skipCertVerify: true).Value),
             BuildSnapshot("Edge", ExitProtocol.Trojan, "203.0.113.10", 443, true, false,
                TrojanExitOptions.Create(sni: "edge.example.test", alpn: ["h2"], skipCertVerify: true).Value, activeSecretRef)),
            (BuildSnapshot("Edge", ExitProtocol.Trojan, "203.0.113.10", 443, true, false,
                TrojanExitOptions.Create(sni: "evil.example.test", alpn: ["h2"], skipCertVerify: false).Value),
             BuildSnapshot("Edge", ExitProtocol.Trojan, "203.0.113.10", 443, true, false,
                TrojanExitOptions.Create(sni: "evil.example.test", alpn: ["h2"], skipCertVerify: false).Value, activeSecretRef)),
            (BuildSnapshot("Edge", ExitProtocol.Trojan, "203.0.113.10", 443, true, false,
                TrojanExitOptions.Create(sni: "edge.example.test", alpn: ["http/1.1"], skipCertVerify: false).Value),
             BuildSnapshot("Edge", ExitProtocol.Trojan, "203.0.113.10", 443, true, false,
                TrojanExitOptions.Create(sni: "edge.example.test", alpn: ["http/1.1"], skipCertVerify: false).Value, activeSecretRef)),
            (BuildSnapshot("Edge", ExitProtocol.Trojan, "203.0.113.10", 443, true, false,
                TrojanExitOptions.Create(sni: "edge.example.test", alpn: ["h2"], network: "ws", wsPath: "/evil").Value),
             BuildSnapshot("Edge", ExitProtocol.Trojan, "203.0.113.10", 443, true, false,
                TrojanExitOptions.Create(sni: "edge.example.test", alpn: ["h2"], network: "ws", wsPath: "/evil").Value, activeSecretRef)),
        ];

        foreach (var (hostile, hostileWithRawRef) in hostilePairs)
        {
            // ValidateConfigAsync rejects with Valid=false; ApplyConfigAsync rejects with SecurityViolationError for both Keep and direct secretId retention.
            var preview = (await _config.ValidateConfigAsync(new(hostile, SecretChanges: [keepChange]))).Value;
            Assert.False(preview.Valid);
            Assert.Contains(preview.Errors, e => e.Contains("secret", StringComparison.OrdinalIgnoreCase));
            Assert.IsType<SecurityViolationError>((await _config.ApplyConfigAsync(new(hostile, "Hostile keep", _context, ExpectedActiveRevision: 1, SecretChanges: [keepChange]))).Error);
            Assert.IsType<SecurityViolationError>((await _config.ApplyConfigAsync(new(hostileWithRawRef, "Hostile implicit", _context, ExpectedActiveRevision: 1))).Error);
        }

        // Benign metadata edits (renaming, toggling udp/excludeFromAutoProbe) keep the exact credential binding and succeed.
        var benignSnapshot = BuildSnapshot("Edge Renamed", ExitProtocol.Trojan, "203.0.113.10", 443, false, true, initialOptions);
        var benignApplied = await CommitAsync(new(benignSnapshot, "Benign rename", _context, ExpectedActiveRevision: 1, SecretChanges: [keepChange]));
        Assert.Equal(2, benignApplied.ActiveRevision);

        // Changing ServerHost WITH explicit SecretChangeAction.Replace succeeds.
        var replacedSnapshot = BuildSnapshot("Edge Renamed", ExitProtocol.Trojan, "198.51.100.55", 443, false, true, initialOptions);
        var replacementSecret = ExitSecretEnvelopeCodec.Encode(ExitSecretMaterial.Create(ExitProtocol.Trojan, "replacement-trojan-secret").Value);
        var replaceChange = new SecretChangeDto(SecretOwnerKind.Exit, exitId, SecretChangeAction.Replace, replacementSecret);
        var replacedApplied = await CommitAsync(new(replacedSnapshot, "Rotated target and secret", _context, ExpectedActiveRevision: 2, SecretChanges: [replaceChange]));
        Assert.Equal(3, replacedApplied.ActiveRevision);

        // Replaying rev 1's superseded secret reference directly (even with matching host/port/protocol) must fail closed.
        var replaySuperseded = BuildSnapshot("Edge Renamed", ExitProtocol.Trojan, "198.51.100.55", 443, false, true, initialOptions, activeSecretRef);
        Assert.IsType<SecurityViolationError>((await _config.ApplyConfigAsync(
            new(replaySuperseded, "Replay superseded secret", _context, ExpectedActiveRevision: 3))).Error);

        // Remove the exit in rev 4, then recreate an exit with the SAME exitId and a DIFFERENT host referencing historical activeSecretRef -> must fail closed.
        var withoutExit = NetworkConfiguration.Create(TrafficSettings.CreateDefault(), BasicEngineSettings.CreateDefault(),
            EngineProfileSettings.CreateDefault(), TunnelSettings.CreateDefault(), DnsSettings.CreateDefault(),
            SnifferSettings.CreateDefault(), [], [], [], [],
            [LeafRoutingRule.CreateMatch(ProxyName.Direct).Value], _clock).Value;
        var removedApplied = await CommitAsync(new(CanonicalConfigJsonCodec.Serialize(withoutExit), "Remove exit", _context, ExpectedActiveRevision: 3));
        Assert.Equal(4, removedApplied.ActiveRevision);

        var recreatedEvil = BuildSnapshot("Edge Evil", ExitProtocol.Trojan, "198.51.100.200", 443, false, true, initialOptions, activeSecretRef);
        var recreatedPreview = (await _config.ValidateConfigAsync(new(recreatedEvil))).Value;
        Assert.False(recreatedPreview.Valid);
        Assert.IsType<SecurityViolationError>((await _config.ApplyConfigAsync(
            new(recreatedEvil, "Recreate removed exit with historical secret", _context, ExpectedActiveRevision: 4))).Error);
    }

    [Fact]
    public async Task InterruptedRootOutcomeReconcilesPendingOperationToRejected()
    {
        await InitializeAsync();
        _supervisor.SubmitFailure = new UnavailableError("Root crashed mid-apply.");
        _supervisor.StatusFailure = new UnavailableError("Root unavailable after crash.");
        var failed = await _config.ApplyConfigAsync(Candidate());
        Assert.IsType<UnavailableError>(failed.Error);
        var pending = (await _store.ListPendingOperationsAsync()).Value.Single();
        Assert.Equal(ConfigApplyOutcome.Pending, pending.Outcome);

        _supervisor.SubmitFailure = null;
        _supervisor.StatusFailure = null;
        _supervisor.OverrideLastOutcome = "Interrupted";
        _supervisor.OverrideLastRevision = pending.CandidateRevisionNumber;
        _supervisor.OverrideActiveRevision = 0;

        var reconciled = await _config.ReconcileStartupAsync(new ReconcileNetworkStartupCommand());
        Assert.True(reconciled.IsSuccess);
        var after = (await _store.GetOperationAsync(pending.OperationId)).Value!;
        Assert.Equal(ConfigApplyOutcome.Rejected, after.Outcome);
    }

    [Fact]
    public async Task DelayTestInvokesHostValidatorAndBlocksPrivateResolutionBeforeSupervisor()
    {
        var blockedValidator = new StubHostValidator(new SecurityViolationError("DNS resolved to loopback."));
        var routingWithValidator = new RoutingHandlers(_store, _supervisor, _monitor, _events, _clock, blockedValidator);

        var refused = await routingWithValidator.TestExitDelayAsync(new("East", TestUrl, 2000));
        Assert.IsType<SecurityViolationError>(refused.Error);
        Assert.Equal(["check.example.test"], blockedValidator.CheckedHosts);
        Assert.Empty(_supervisor.Delays);

        var okValidator = new StubHostValidator(UnitResult.Success());
        var allowedRouting = new RoutingHandlers(_store, _supervisor, _monitor, _events, _clock, okValidator);
        var ok = await allowedRouting.TestExitDelayAsync(new("East", TestUrl, 2000));
        Assert.True(ok.IsSuccess);
        Assert.Equal(42, ok.Value);
        Assert.Equal(["check.example.test"], okValidator.CheckedHosts);
        Assert.Single(_supervisor.Delays);
    }

    [Fact]
    public async Task BeginApplyConfigAsyncReturnsPendingWhileBlockedRejectsConcurrentKeyReplaysSameKeyAndAuditsCompletion()
    {
        await InitializeAsync();
        var audit = new RecordingAudit();
        var config = new NetworkConfigHandlers(_store, new MihomoConfigCompiler(new MihomoConfigVerifier()),
            new SqliteMaterializedAssetRepository(_location), _supervisor, _monitor, _events, _clock,
            Path.Combine(_root, "providers"), audit: audit);
        var stream = _events.Subscribe(Observe).Value.GetAsyncEnumerator();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource<Result<SupervisorStatusSnapshot>>(TaskCreationOptions.RunContinuationsAsynchronously);
        _supervisor.OnSubmit = async (revision, ct) =>
        {
            entered.TrySetResult();
            return await release.Task.WaitAsync(ct);
        };
        _supervisor.OnGetStatus = _ => ValueTask.FromResult<Result<SupervisorStatusSnapshot>>(new SupervisorStatusSnapshot(
            EnginePhase.Running, ConfigRevisionPhase.Validating, GuardPhase.Open, 0, 0, 123, 0, 1, 1, 0,
            null, null, null, EngineFaultKind.None, 1, 1, "Pending", null));

        var candidate = Candidate();
        var first = new BeginApplyNetworkConfigCommand(candidate.CanonicalSnapshotJson, candidate.Summary,
            _context, ExpectedActiveRevision: 0, ClientRequestKey: "async-one");
        var accepted = await config.BeginApplyConfigAsync(first);
        Assert.True(accepted.IsSuccess, accepted.IsFailure ? accepted.Error.Message : null);
        Assert.Equal(ConfigApplyOutcome.Pending, accepted.Value.Outcome);
        Assert.Equal(1, accepted.Value.CandidateRevision);
        Assert.Equal(0, accepted.Value.ActiveRevision);

        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        var inflight = (await config.GetConfigOperationAsync(new(accepted.Value.OperationId))).Value;
        Assert.Equal("Validating", inflight.Phase);
        Assert.Equal(ConfigApplyOutcome.Pending, inflight.Outcome);

        var concurrent = await config.BeginApplyConfigAsync(first with { ClientRequestKey = "async-two" });
        Assert.IsType<ConflictError>(concurrent.Error);

        var replay = await config.BeginApplyConfigAsync(first);
        Assert.True(replay.IsSuccess);
        Assert.Equal(accepted.Value.OperationId, replay.Value.OperationId);
        Assert.Equal(ConfigApplyOutcome.Pending, replay.Value.Outcome);
        Assert.Equal(1, _supervisor.Submissions);

        release.SetResult(new SupervisorStatusSnapshot(
            EnginePhase.Running, ConfigRevisionPhase.Committed, GuardPhase.Open, 1, 0, 123, 0, 1, 1, 0,
            null, null, null, EngineFaultKind.None, null, 1, "Committed", null));

        var settled = await WaitForUnitOperationAsync(config, accepted.Value.OperationId);
        Assert.Equal(ConfigApplyOutcome.Committed, settled.Outcome);
        Assert.Contains(audit.Events, e => e.ActionKind == ControlActionKind.ConfigurationApplied && e.Succeeded);

        Assert.True(await stream.MoveNextAsync());
        Assert.Equal("network.config", stream.Current.EventKind);
        await stream.DisposeAsync();

        _supervisor.OnSubmit = null;
        _supervisor.OnGetStatus = null;
        var next = await config.BeginApplyConfigAsync(first with { ExpectedActiveRevision = 1, ClientRequestKey = "async-two" });
        Assert.True(next.IsSuccess, next.IsFailure ? next.Error.Message : null);
        Assert.Equal(ConfigApplyOutcome.Committed, (await WaitForUnitOperationAsync(config, next.Value.OperationId)).Outcome);
        await config.DrainAsync();
    }

    [Fact]
    public async Task BeginApplyConfigAsyncRetiresDefinitivePreStageRefusalInBackground()
    {
        await InitializeAsync();
        var audit = new RecordingAudit();
        var config = new NetworkConfigHandlers(_store, new MihomoConfigCompiler(new MihomoConfigVerifier()),
            new SqliteMaterializedAssetRepository(_location), _supervisor, _monitor, _events, _clock,
            Path.Combine(_root, "providers"), audit: audit);
        var stream = _events.Subscribe(Observe).Value.GetAsyncEnumerator();
        _supervisor.OverrideActiveRevision = 0;
        _supervisor.OverrideLastRevision = 0;
        _supervisor.OverrideLastOutcome = "Committed";
        _supervisor.SubmitFailure = new ValidationFailedError("Root rejected candidate before staging.");

        var candidate = Candidate();
        var accepted = await config.BeginApplyConfigAsync(new(candidate.CanonicalSnapshotJson, candidate.Summary,
            _context, ExpectedActiveRevision: 0, ClientRequestKey: "prestage-fail"));
        Assert.True(accepted.IsSuccess);
        Assert.Equal(ConfigApplyOutcome.Pending, accepted.Value.Outcome);

        var settled = await WaitForUnitOperationAsync(config, accepted.Value.OperationId);
        Assert.Equal(ConfigApplyOutcome.Rejected, settled.Outcome);
        Assert.Empty((await _store.ListPendingOperationsAsync()).Value);
        Assert.False(Assert.Single((await _store.ListRevisionsAsync(10)).Value).MaterializedOnRoot);
        Assert.Contains(audit.Events, e => e.ActionKind == ControlActionKind.ConfigurationApplied && !e.Succeeded);
        Assert.True(await stream.MoveNextAsync());
        Assert.Equal("network.config", stream.Current.EventKind);
        await stream.DisposeAsync();
        await config.DrainAsync();
    }

    [Fact]
    public async Task BeginApplyConfigAsyncPollsUntilSupervisorSettlesAfterTimeout()
    {
        await InitializeAsync();
        var audit = new RecordingAudit();
        var config = new NetworkConfigHandlers(_store, new MihomoConfigCompiler(new MihomoConfigVerifier()),
            new SqliteMaterializedAssetRepository(_location), _supervisor, _monitor, _events, _clock,
            Path.Combine(_root, "providers"), audit: audit);
        var statusReads = 0;
        _supervisor.SubmitFailure = new TimeoutError("IPC deadline elapsed.");
        _supervisor.OnGetStatus = _ =>
        {
            var read = Interlocked.Increment(ref statusReads);
            return ValueTask.FromResult<Result<SupervisorStatusSnapshot>>(read <= 1
                ? new SupervisorStatusSnapshot(EnginePhase.Running, ConfigRevisionPhase.RollingBack, GuardPhase.Open,
                    0, 0, 123, 0, 1, 1, 0, null, null, null, EngineFaultKind.None, 1, 1, "Pending", null)
                : new SupervisorStatusSnapshot(EnginePhase.Running, ConfigRevisionPhase.RolledBack, GuardPhase.Open,
                    0, 0, 123, 0, 1, 1, 0, null, null, null, EngineFaultKind.None, null, 1, "RolledBack", null));
        };

        var candidate = Candidate();
        var accepted = await config.BeginApplyConfigAsync(new(candidate.CanonicalSnapshotJson, candidate.Summary,
            _context, ExpectedActiveRevision: 0, ClientRequestKey: "timeout-settle"));
        Assert.True(accepted.IsSuccess);
        Assert.Equal(ConfigApplyOutcome.Pending, accepted.Value.Outcome);

        var settled = await WaitForUnitOperationAsync(config, accepted.Value.OperationId);
        Assert.Equal(ConfigApplyOutcome.RolledBack, settled.Outcome);
        Assert.True(statusReads >= 2);
        Assert.Contains(audit.Events, e => e.ActionKind == ControlActionKind.ConfigurationApplied && !e.Succeeded);
        await config.DrainAsync();
    }

    [Fact]
    public async Task DrainAsyncCancelsInFlightBackgroundApplyReleasesLockAndPreservesPendingOperation()
    {
        await InitializeAsync();
        var config = new NetworkConfigHandlers(_store, new MihomoConfigCompiler(new MihomoConfigVerifier()),
            new SqliteMaterializedAssetRepository(_location), _supervisor, _monitor, _events, _clock,
            Path.Combine(_root, "providers"));
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var canceled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        _supervisor.OnSubmit = async (_, ct) =>
        {
            entered.TrySetResult();
            try
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, ct);
                throw new InvalidOperationException("Unreachable.");
            }
            catch (OperationCanceledException)
            {
                canceled.TrySetResult();
                throw;
            }
        };

        var candidate = Candidate();
        var accepted = await config.BeginApplyConfigAsync(new(candidate.CanonicalSnapshotJson, candidate.Summary,
            _context, ExpectedActiveRevision: 0, ClientRequestKey: "drain-cancel"));
        Assert.True(accepted.IsSuccess);
        Assert.Equal(ConfigApplyOutcome.Pending, accepted.Value.Outcome);

        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        await config.DrainAsync();
        await canceled.Task.WaitAsync(TimeSpan.FromSeconds(5));

        var pending = (await _store.ListPendingOperationsAsync()).Value;
        Assert.Equal(accepted.Value.OperationId, Assert.Single(pending).OperationId);

        var lockCheck = await _monitor.BeginPlannedAsync(configuration: false, failImmediatelyIfBusy: true, CancellationToken.None);
        Assert.True(lockCheck.IsSuccess);
        await lockCheck.Value.DisposeAsync();

        var afterDrain = await config.BeginApplyConfigAsync(new(candidate.CanonicalSnapshotJson, candidate.Summary,
            _context, ExpectedActiveRevision: 0, ClientRequestKey: "after-drain"));
        Assert.IsType<UnavailableError>(afterDrain.Error);
    }

    [Fact]
    public async Task BeginRollbackConfigAsyncReturnsPendingAndCompletesAsynchronouslyWithAudit()
    {
        await InitializeAsync();
        var audit = new RecordingAudit();
        var config = new NetworkConfigHandlers(_store, new MihomoConfigCompiler(new MihomoConfigVerifier()),
            new SqliteMaterializedAssetRepository(_location), _supervisor, _monitor, _events, _clock,
            Path.Combine(_root, "providers"), audit: audit);
        await CommitAsync(Candidate() with { ExpectedActiveRevision = 0 });
        await CommitAsync(Candidate() with { ExpectedActiveRevision = 1 });

        var stream = _events.Subscribe(Observe).Value.GetAsyncEnumerator();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource<Result<SupervisorStatusSnapshot>>(TaskCreationOptions.RunContinuationsAsynchronously);
        _supervisor.OnRollback = async (_, ct) =>
        {
            entered.TrySetResult();
            return await release.Task.WaitAsync(ct);
        };

        var accepted = await config.BeginRollbackConfigAsync(new(1, _context, ExpectedActiveRevision: 2, ClientRequestKey: "rb-async"));
        Assert.True(accepted.IsSuccess, accepted.IsFailure ? accepted.Error.Message : null);
        Assert.Equal(ConfigApplyOutcome.Pending, accepted.Value.Outcome);
        Assert.Equal(1, accepted.Value.CandidateRevision);
        Assert.Equal(2, accepted.Value.ActiveRevision);

        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        release.SetResult(new SupervisorStatusSnapshot(
            EnginePhase.Running, ConfigRevisionPhase.RolledBack, GuardPhase.Open, 1, 0, 123, 0, 1, 2, 0,
            null, null, null, EngineFaultKind.None, null, 1, "RolledBack", null));

        var settled = await WaitForUnitOperationAsync(config, accepted.Value.OperationId);
        Assert.Equal(ConfigApplyOutcome.RolledBack, settled.Outcome);
        Assert.Equal(1, (await _store.GetRevisionStateAsync()).Value.ActiveRevisionNumber);
        Assert.Contains(audit.Events, e => e.ActionKind == ControlActionKind.ConfigurationRolledBack && e.Succeeded);
        Assert.True(await stream.MoveNextAsync());
        Assert.Equal("network.config", stream.Current.EventKind);
        await stream.DisposeAsync();
        await config.DrainAsync();
    }

    [Fact]
    public async Task RollbackConfigAsyncAndBeginRollbackConfigAsyncRecordRollbackFailedWithoutAdvancingActiveRevision()
    {
        await InitializeAsync();
        var audit = new RecordingAudit();
        var config = new NetworkConfigHandlers(_store, new MihomoConfigCompiler(new MihomoConfigVerifier()),
            new SqliteMaterializedAssetRepository(_location), _supervisor, _monitor, _events, _clock,
            Path.Combine(_root, "providers"), audit: audit);
        await CommitAsync(Candidate() with { ExpectedActiveRevision = 0 });
        await CommitAsync(Candidate() with { ExpectedActiveRevision = 1 });

        _supervisor.OnRollback = (_, _) => ValueTask.FromResult<Result<SupervisorStatusSnapshot>>(
            new SupervisorStatusSnapshot(EnginePhase.Faulted, ConfigRevisionPhase.RollbackFailed, GuardPhase.FaultedOpen,
                2, 1, null, 0, 1, 3, 0, null, null, null, EngineFaultKind.None, null, 1, "RollbackFailed", null));

        var syncResult = await config.RollbackConfigAsync(new(1, _context, ExpectedActiveRevision: 2, ClientRequestKey: "rb-fail-sync"));
        Assert.True(syncResult.IsSuccess, syncResult.IsFailure ? syncResult.Error.Message : null);
        Assert.Equal(ConfigApplyOutcome.RollbackFailed, syncResult.Value.Outcome);
        Assert.Equal(2, (await _store.GetRevisionStateAsync()).Value.ActiveRevisionNumber);
        var syncOp = (await config.GetConfigOperationAsync(new(syncResult.Value.OperationId))).Value;
        Assert.Equal(ConfigApplyOutcome.RollbackFailed, syncOp.Outcome);
        Assert.False(string.IsNullOrWhiteSpace(syncOp.Detail));
        Assert.Empty(audit.Events);

        var stream = _events.Subscribe(Observe).Value.GetAsyncEnumerator();
        var accepted = await config.BeginRollbackConfigAsync(new(1, _context, ExpectedActiveRevision: 2, ClientRequestKey: "rb-fail-async"));
        Assert.True(accepted.IsSuccess, accepted.IsFailure ? accepted.Error.Message : null);
        Assert.Equal(ConfigApplyOutcome.Pending, accepted.Value.Outcome);

        var settled = await WaitForUnitOperationAsync(config, accepted.Value.OperationId);
        Assert.Equal(ConfigApplyOutcome.RollbackFailed, settled.Outcome);
        Assert.False(string.IsNullOrWhiteSpace(settled.Detail));
        Assert.Equal(2, (await _store.GetRevisionStateAsync()).Value.ActiveRevisionNumber);
        Assert.Contains(audit.Events, e => e.ActionKind == ControlActionKind.ConfigurationRolledBack && !e.Succeeded);
        Assert.True(await stream.MoveNextAsync());
        Assert.Equal("network.config", stream.Current.EventKind);
        await stream.DisposeAsync();
        await config.DrainAsync();
    }

    [Fact]
    public async Task ReadOperationAsyncKeepsVerifyingAndRollingBackPhasesMonotonicWhileBackgroundRunFinalizes()
    {
        await InitializeAsync();
        var config = new NetworkConfigHandlers(_store, new MihomoConfigCompiler(new MihomoConfigVerifier()),
            new SqliteMaterializedAssetRepository(_location), _supervisor, _monitor, _events, _clock,
            Path.Combine(_root, "providers"));
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource<Result<SupervisorStatusSnapshot>>(TaskCreationOptions.RunContinuationsAsynchronously);
        var currentStatus = new SupervisorStatusSnapshot(
            EnginePhase.Running, ConfigRevisionPhase.Committed, GuardPhase.Open, 1, 0, 123, 0, 1, 1, 0,
            null, null, null, EngineFaultKind.None, null, 1, "Committed", null);
        _supervisor.OnSubmit = async (_, ct) =>
        {
            entered.TrySetResult();
            return await release.Task.WaitAsync(ct);
        };
        _supervisor.OnGetStatus = _ => ValueTask.FromResult<Result<SupervisorStatusSnapshot>>(currentStatus);

        var candidate = Candidate();
        var accepted = await config.BeginApplyConfigAsync(new(candidate.CanonicalSnapshotJson, candidate.Summary,
            _context, ExpectedActiveRevision: 0, ClientRequestKey: "monotonic-finalize"));
        Assert.True(accepted.IsSuccess, accepted.IsFailure ? accepted.Error.Message : null);

        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        var verifying = (await config.GetConfigOperationAsync(new(accepted.Value.OperationId))).Value;
        Assert.Equal(ConfigApplyOutcome.Pending, verifying.Outcome);
        Assert.Equal("Verifying", verifying.Phase);
        Assert.Equal((long)ConfigRevisionPhase.Verifying, verifying.OperationVersion);

        currentStatus = new SupervisorStatusSnapshot(
            EnginePhase.Running, ConfigRevisionPhase.RolledBack, GuardPhase.Open, 0, 0, 123, 0, 1, 1, 0,
            null, null, null, EngineFaultKind.None, null, 1, "RolledBack", null);
        var rollingBack = (await config.GetConfigOperationAsync(new(accepted.Value.OperationId))).Value;
        Assert.Equal(ConfigApplyOutcome.Pending, rollingBack.Outcome);
        Assert.Equal("RollingBack", rollingBack.Phase);
        Assert.Equal((long)ConfigRevisionPhase.RollingBack, rollingBack.OperationVersion);

        release.SetResult(new SupervisorStatusSnapshot(
            EnginePhase.Running, ConfigRevisionPhase.Committed, GuardPhase.Open, 1, 0, 123, 0, 1, 1, 0,
            null, null, null, EngineFaultKind.None, null, 1, "Committed", null));
        Assert.Equal(ConfigApplyOutcome.Committed, (await WaitForUnitOperationAsync(config, accepted.Value.OperationId)).Outcome);
        await config.DrainAsync();
    }

    private async Task<ConfigOperationStatusDto> WaitForUnitOperationAsync(NetworkConfigHandlers config, Guid operationId)
    {
        var elapsed = System.Diagnostics.Stopwatch.StartNew();
        while (true)
        {
            var status = await config.GetConfigOperationAsync(new(operationId));
            Assert.True(status.IsSuccess, status.IsFailure ? status.Error.Message : null);
            if (status.Value.Outcome != ConfigApplyOutcome.Pending)
            {
                return status.Value;
            }

            if (elapsed.Elapsed >= TimeSpan.FromSeconds(5))
            {
                Assert.Fail($"Operation {operationId:D} remained Pending after 5s.");
            }

            await Task.Delay(20);
        }
    }

    private async Task<ConfigApplyResultDto> CommitAsync(ApplyNetworkConfigCommand command)
    {
        var applied = await _config.ApplyConfigAsync(command);
        Assert.True(applied.IsSuccess, applied.IsFailure ? applied.Error.Code.ToString() : null);
        Assert.Equal(ConfigApplyOutcome.Committed, applied.Value.Outcome);
        return applied.Value;
    }

    private ApplyNetworkConfigCommand Candidate(ExitProtocol protocol = ExitProtocol.Socks5,
        RuleKind predicate = RuleKind.Domain, bool geodataMode = false)
    {
        ExitProtocolOptions options = protocol switch
        {
            ExitProtocol.Socks5 => Socks5ExitOptions.Create(tls: true).Value,
            ExitProtocol.Http => HttpExitOptions.Create(tls: true).Value,
            ExitProtocol.Shadowsocks => ShadowsocksExitOptions.Create("aes-256-gcm").Value,
            ExitProtocol.Trojan => TrojanExitOptions.Create().Value,
            ExitProtocol.VMess => VMessExitOptions.Create().Value,
            ExitProtocol.VLess => VLessExitOptions.Create().Value,
            ExitProtocol.Hysteria2 => Hysteria2ExitOptions.Create().Value,
            ExitProtocol.WireGuard => WireGuardExitOptions.Create("10.0.0.2", "fixtureKey==").Value,
            ExitProtocol.Tuic => TuicExitOptions.Create().Value,
            _ => throw new ArgumentOutOfRangeException(nameof(protocol)),
        };
        ExitSpec Exit(string name, string server, ExitProtocolOptions fields) =>
            ExitSpec.Create(EntityId.NewGuidV7(_clock), ProxyName.Create(name).Value, fields.Protocol,
                HostEndpoint.Create(server).Value, ListenPort.Create(443).Value, false, true, fields).Value;
        var east = Exit("East", "east.example.test", options);
        var west = Exit("West", "west.example.test", Socks5ExitOptions.Create(tls: true).Value);
        var group = ProxyGroupSpec.Create(EntityId.NewGuidV7(_clock), GroupName.Create("Work").Value,
            ProxyGroupKind.Select, [east.Name, west.Name], []).Value;
        var match = predicate switch { RuleKind.GeoIp => "US", RuleKind.GeoSite => "category-ads", _ => "a.example.test" };
        var basic = BasicEngineSettings.Create(ProxyPort.Default, null, null, false, BindHost.Loopback, null,
            RoutingMode.Rule, false, EngineLogLevel.Info, true, true, 30, geodataMode).Value;
        var config = NetworkConfiguration.Create(TrafficSettings.CreateDefault(), basic,
            EngineProfileSettings.CreateDefault(), TunnelSettings.CreateDefault(), DnsSettings.CreateDefault(),
            SnifferSettings.CreateDefault(), [east, west], [], [], [group],
            [
                LeafRoutingRule.Create(predicate, match, group.Name.ToProxyName()).Value,
                LeafRoutingRule.Create(RuleKind.Domain, "b.example.test", east.Name).Value,
                LeafRoutingRule.Create(RuleKind.Domain, "c.example.test", west.Name).Value,
                LeafRoutingRule.Create(RuleKind.DomainSuffix, "example.test", group.Name.ToProxyName()).Value,
                LeafRoutingRule.CreateMatch(ProxyName.Direct).Value,
            ], _clock).Value;
        return new(CanonicalConfigJsonCodec.Serialize(config), "Set routing", _context);
    }

    private sealed class Observations(TestClock clock) : IDirectPathProbe, IRouteSurveyGateway, IPrimaryInterfaceObserver
    {
        public ProbeOutcome Path { get; set; } = ProbeOutcome.Up;
        public bool LinkUp { get; set; } = true;
        public int DirectCalls { get; private set; }
        public int Surveys { get; private set; }
        public TaskCompletionSource Entered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private TaskCompletionSource<ProbeOutcome>? _pending;

        public TaskCompletionSource<ProbeOutcome> HoldDirectProbe() =>
            _pending = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public async ValueTask<Result<ProbeOutcome>> ProbeDirectPathAsync(TimeSpan timeout, CancellationToken ct)
        {
            DirectCalls++;
            if (_pending is not { } pending) return Path;
            _pending = null;
            Entered.SetResult();
            return await pending.Task.WaitAsync(ct);
        }

        public ValueTask<Result<PrimaryInterfaceSnapshot>> ObservePrimaryInterfaceAsync(CancellationToken ct) =>
            ValueTask.FromResult<Result<PrimaryInterfaceSnapshot>>(new PrimaryInterfaceSnapshot(
                clock.GetUtcNow(), "en7", "fixture", LinkUp, []));

        public ValueTask<Result<RouteSurveySnapshot>> ObserveStructuredRoutesAsync(int maxRoutes, CancellationToken ct)
        {
            Surveys++;
            return ValueTask.FromResult<Result<RouteSurveySnapshot>>(new RouteSurveySnapshot(clock.GetUtcNow(), "en7",
                false, [new("0.0.0.0/0", "192.0.2.1", "en7", "UG", true, false)]));
        }

        public ValueTask<Result<IReadOnlyList<string>>> ObserveRouteTableAsync(CancellationToken ct) =>
            throw new NotSupportedException();
    }

    private sealed class Supervisor : IRootSupervisorGateway
    {
        public List<string> Calls { get; } = [];
        public List<(string Exit, string Url, TimeSpan Timeout)> Delays { get; } = [];
        public EnginePhase Phase { get; set; } = EnginePhase.Running;
        public bool ControllerDown { get; set; }
        public bool RestartFails { get; set; }
        public bool ConfirmSelection { get; set; } = true;
        public Error? TransportSizeFailure { get; set; }
        public Error? SubmitFailure { get; set; }
        public Error? StatusFailure { get; set; }
        public Func<long, CancellationToken, ValueTask<Result<SupervisorStatusSnapshot>>>? OnSubmit { get; set; }
        public Func<CancellationToken, ValueTask<Result<SupervisorStatusSnapshot>>>? OnGetStatus { get; set; }
        public Func<long?, CancellationToken, ValueTask<Result<SupervisorStatusSnapshot>>>? OnRollback { get; set; }
        public string? OverrideLastOutcome { get; set; }
        public long? OverrideLastRevision { get; set; }
        public long? OverrideActiveRevision { get; set; }
        public int Submissions { get; private set; }
        private long _active = 1;
        private string _selected = "West";

        public UnitResult ValidateRevisionTransportSize(string canonicalSnapshotJson, IReadOnlyDictionary<Guid, string>? resolvedSecrets) =>
            TransportSizeFailure ?? UnitResult.Success();

        private SupervisorStatusSnapshot Status => new(Phase, ConfigRevisionPhase.Committed, GuardPhase.Open,
            OverrideActiveRevision ?? _active, 0, Phase == EnginePhase.Running ? 123 : null, 0, 1, 1, 0, null, null, null,
            EngineFaultKind.None, null, OverrideLastRevision ?? _active, OverrideLastOutcome ?? "Committed", null);

        public ValueTask<Result<SupervisorStatusSnapshot>> GetStatusAsync(CancellationToken ct)
        {
            Calls.Add("status");
            if (OnGetStatus is { } onGetStatus) return onGetStatus(ct);
            return StatusFailure is { } failure
                ? ValueTask.FromResult<Result<SupervisorStatusSnapshot>>(failure)
                : ValueTask.FromResult<Result<SupervisorStatusSnapshot>>(Status);
        }

        public ValueTask<Result<string>> GetVersionAsync(CancellationToken ct) =>
            ValueTask.FromResult<Result<string>>(ControllerDown ? new UnavailableError("No response.") : "fixture");

        public ValueTask<UnitResult> RestartEngineAsync(CancellationToken ct)
        {
            Calls.Add("restart");
            return ValueTask.FromResult<UnitResult>(RestartFails ? new UnavailableError("Restart failed.") : UnitResult.Success());
        }

        public ValueTask<Result<SupervisorStatusSnapshot>> SubmitRevisionAsync(long revision, long expectedActiveRevision,
            string digest, string canonicalSnapshotJson, IReadOnlyDictionary<Guid, string>? resolvedSecrets, CancellationToken ct)
        {
            Submissions++;
            if (OnSubmit is { } onSubmit) return onSubmit(revision, ct);
            if (SubmitFailure is { } failure)
            {
                return ValueTask.FromResult<Result<SupervisorStatusSnapshot>>(failure);
            }

            _active = revision;
            return ValueTask.FromResult<Result<SupervisorStatusSnapshot>>(Status);
        }

        public ValueTask<UnitResult> SelectProxyAsync(string groupName, string proxyName, CancellationToken ct)
        {
            Calls.Add($"select:{groupName}/{proxyName}");
            if (ConfirmSelection) _selected = proxyName;
            return ValueTask.FromResult(UnitResult.Success());
        }

        public ValueTask<Result<LiveProxyGroupsSnapshot>> ListProxyGroupsDetailedAsync(CancellationToken ct)
        {
            Calls.Add("readback");
            return ValueTask.FromResult<Result<LiveProxyGroupsSnapshot>>(new LiveProxyGroupsSnapshot(
                new Dictionary<string, IReadOnlyList<string>> { ["Work"] = ["East", "West"] },
                new Dictionary<string, string> { ["Work"] = _selected }));
        }

        public ValueTask<Result<int>> TestSingleExitDelayAsync(string exit, string url, TimeSpan timeout, CancellationToken ct)
        {
            Delays.Add((exit, url, timeout));
            return ValueTask.FromResult<Result<int>>(42);
        }

        public ValueTask<UnitResult> RestoreSystemProxyAsync(CancellationToken ct) => ValueTask.FromResult(UnitResult.Success());

        public ValueTask<UnitResult> StartEngineAsync(CancellationToken ct) => throw new NotSupportedException();
        public ValueTask<UnitResult> StopEngineAsync(CancellationToken ct) => throw new NotSupportedException();
        public ValueTask<UnitResult> ReloadEngineAsync(CancellationToken ct) => throw new NotSupportedException();
        public ValueTask<UnitResult> UnsealIdempotentlyAsync(CancellationToken ct) => throw new NotSupportedException();
        public ValueTask<Result<SupervisorStatusSnapshot>> RollbackRevisionAsync(long? revision, CancellationToken ct) =>
            OnRollback is { } onRollback ? onRollback(revision, ct) : throw new NotSupportedException();
        public ValueTask<Result<IReadOnlyList<SupervisorGeodataEntry>>> GetGeodataStatusAsync(CancellationToken ct) =>
            throw new NotSupportedException();
        public ValueTask<UnitResult> InstallStagedGeodataAsync(GeodataKind kind, string path, string hash,
            CancellationToken ct) => throw new NotSupportedException();
        public ValueTask<UnitResult> InstallStagedProviderAsync(MaterializedAssetKind kind, string name, string path,
            string hash, CancellationToken ct) => throw new NotSupportedException();
        public ValueTask<Result<SupervisorSystemProxyRestoreResult>> RestoreSystemProxyDetailedAsync(CancellationToken ct) =>
            throw new NotSupportedException();
        public ValueTask<Result<(long Sequence, string DigestHex)?>> ReadAuditTipAnchorAsync(CancellationToken ct) =>
            throw new NotSupportedException();
        public ValueTask<UnitResult> AdvanceAuditTipAnchorAsync(long seq, string previous, string digest, CancellationToken ct) =>
            throw new NotSupportedException();
        public ValueTask<Result<string?>> ReadBaselineDigestAnchorAsync(CancellationToken ct) => throw new NotSupportedException();
        public ValueTask<Result<IReadOnlyDictionary<string, IReadOnlyList<string>>>> ListProxyGroupsAsync(CancellationToken ct) =>
            throw new NotSupportedException();
    }

    private sealed class RecordingAudit : ISystemAuditRecorder
    {
        public List<(ControlActionKind ActionKind, string Target, bool Succeeded, string? Detail)> Events { get; } = [];

        public ValueTask<Result<bool>> RecordSystemEventAsync(
            ControlActionKind actionKind, string target, bool succeeded, string? detail = null,
            CancellationToken cancellationToken = default)
        {
            lock (Events)
            {
                Events.Add((actionKind, target, succeeded, detail));
            }
            return ValueTask.FromResult<Result<bool>>(true);
        }
    }

    private sealed class StubHostValidator(UnitResult response) : IOutboundHostValidator
    {
        public List<string> CheckedHosts { get; } = [];

        public ValueTask<UnitResult> ValidatePublicHostAsync(Uri uri, CancellationToken cancellationToken = default)
        {
            CheckedHosts.Add(uri.DnsSafeHost);
            return ValueTask.FromResult(response);
        }
    }
}
