using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using SwitchBoard.Kernel;
using SwitchBoard.Kernel.Fsm;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Domain.Configuration;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Root.Anchors;
using SwitchBoard.Root.Ipc;
using SwitchBoard.Root.Layout;
using SwitchBoard.Root.MacOS.Ipc;
using SwitchBoard.Root.MacOS.Native;
using SwitchBoard.Root.Runtime;
using SwitchBoard.Root.Storage;
using SwitchBoard.Transport;
using static SwitchBoard.Transport.IpcCommandKind;

namespace SwitchBoard.Root.Coordinator;

// SECURITY INVARIANT: INV-FSM-TOTAL
// One writer runs normal transitions. Status reads immutable snapshots. Emergency unseal has its own fence.
public sealed partial class RootSupervisorCoordinator : IAsyncDisposable
{
    private static readonly RootJsonContext Json = RootJsonContext.Default;
    private readonly RootLayout _layout;
    private readonly RootFilesystem _files;
    private readonly IRootRuntimeServices _runtime;
    private readonly TimeProvider _clock;
    private readonly long _start;
    private readonly TimeSpan _liveVerifyDuration;
    private readonly SemaphoreSlim _operations = new(1, 1);
    private readonly CancellationTokenSource _shutdown = new();
    private readonly AuditTipAnchorStore _audit;
    private readonly BaselineDigestAnchorStore _baseline;
    private readonly RevisionStore _revisions;
    private readonly EngineRunStateStore _runState;
    private readonly StagedAssetPromoter _assets;
    private readonly Lock _desiredStateLock = new();
    private bool _desiredRunning;
    private volatile EngineState _engine = EngineState.Initial;
    private volatile ConfigRevisionState _revision = ConfigRevisionState.Initial;
    private volatile GuardState _guard = GuardState.Initial;
    private volatile RevisionOutcomeRecord? _outcome;
    private volatile NetworkManagementPlan? _activePlan;
    private long _operationId;
    private int _disposed;

    public RootSupervisorCoordinator(RootLayout layout, RootFilesystem files, IRootRuntimeServices runtime,
        TimeProvider clock, TimeSpan? liveVerifyDuration = null, uint? serviceUid = null)
    {
        _layout = layout;
        _files = files;
        _runtime = runtime;
        _clock = clock;
        _start = clock.GetTimestamp();
        _liveVerifyDuration = liveVerifyDuration ?? ConfigRevisionFsm.LiveVerifyWindow;
        if (layout.IsSandbox != files.IsSandbox || _liveVerifyDuration < TimeSpan.Zero ||
            !layout.IsSandbox && _liveVerifyDuration != ConfigRevisionFsm.LiveVerifyWindow)
        {
            throw new ArgumentException("Invalid runtime or verification window.");
        }

        _audit = new(layout, files);
        _baseline = new(layout, files);
        _revisions = new(layout, files);
        _runState = new(layout, files);
        _assets = new(layout, files, serviceUid);
        RecoverRevision();
        _desiredRunning = _runState.TryReadDesiredRunning(out _);
        _runtime.EngineProcessExited += OnProcessExited;
    }

    public EngineState EngineState => _engine;
    public ConfigRevisionState RevisionState => _revision;
    public GuardState GuardState => _guard;

    // SECURITY INVARIANT: INV-FSM-MONOTONIC
    private FsmClock Now() => new(_clock.GetUtcNow(), _clock.GetElapsedTime(_start));

    private long NextOperation()
    {
        _operationId = checked(Math.Max(_operationId, Math.Max(_engine.OperationId, _guard.OperationId)) + 1);
        return _operationId;
    }

    public RootStatusResponse GetStatus()
    {
        var engine = _engine;
        var revision = _revision;
        var guard = _guard;
        return new(engine.Phase, revision.Phase, guard.Phase, revision.ActiveRevision, revision.PreviousGoodRevision,
            engine.Pid, guard.DroppedPacketCount, engine.EngineGeneration, revision.OperationId, guard.OperationId,
            _audit.Read(), _baseline.Read(), _outcome, engine.FaultKind, revision.InFlightRevision);
    }

    public async Task<IpcResponseFrame> HandleRequestAsync(UdsRequestContext context, CancellationToken ct = default)
    {
        var request = context.Request;
        var command = request.Command;
        var id = request.RequestId;
        // SECURITY INVARIANT: INV-ROOT-ANCHORS & INV-IPC-BOUNDED
        // Even a valid DaemonControl command has no authority on these sockets.
        // On local.sock, uid == 0 is admitted solely so switchboard-installer can inspect status and unseal;
        // operator-only baseline approval and runtime overrides require a non-root _switchboard_ops operator.
        if (context.SocketKind is not (IpcSocketKind.RootLocal or IpcSocketKind.RootDaemon) ||
            !IpcSocketPolicy.IsAllowed(context.SocketKind, command) ||
            command == AnchorApproveBaselineDigest && context.SocketKind != IpcSocketKind.RootLocal ||
            context.SocketKind == IpcSocketKind.RootLocal && context.Peer.Uid == 0 &&
            command is not (RootGetStatus or GuardUnseal))
        {
            return Failure(id, ErrorCode.Forbidden);
        }

        if (request.ProtocolVersion != IpcSocketPolicy.ProtocolVersion ||
            request.PayloadJson?.Length > IpcSocketPolicy.MaxFrameBytes(context.SocketKind))
        {
            return Failure(id, ErrorCode.ProtocolViolation);
        }

        try
        {
            var caller = FormattableString.Invariant($"uid={context.Peer.Uid} pid={context.Peer.Pid}");
            var epoch = Interlocked.Read(ref _unsealEpoch);
            switch (command)
            {
                case GuardUnseal:
                    Read(request, Json.EmptyRequest);
                    return Reply(id, Unseal(new EmergencyUnseal(caller), clearDesiredRunning: true));
                case RootGetStatus:
                    Read(request, Json.EmptyRequest);
                    return Reply(id, GetStatus(), Json.RootStatusResponse);
                case AnchorReadAuditTip:
                    Read(request, Json.EmptyRequest);
                    return Reply(id, _audit.Read(), Json.AuditTipAnchor);
                case AnchorReadBaselineDigest:
                    Read(request, Json.EmptyRequest);
                    return Reply(id, _baseline.Read(), Json.BaselineDigestAnchor);
            }

            using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, _shutdown.Token);
            await _operations.WaitAsync(linked.Token);
            try
            {
                linked.Token.ThrowIfCancellationRequested();
                if (!Current(epoch))
                {
                    return Failure(id, ErrorCode.Conflict);
                }

                return await DispatchAsync(request, caller, epoch, linked.Token);
            }
            finally
            {
                _operations.Release();
            }
        }
        catch (JsonException)
        {
            return Failure(id, ErrorCode.ProtocolViolation);
        }
        catch (OperationCanceledException)
        {
            return Failure(id, ErrorCode.Timeout);
        }
        catch (Exception)
        {
            // SECURITY INVARIANT: INV-SECRETS-ISOLATED
            // Even unexpected adapter exceptions cannot disclose file contents, credentials or engine diagnostics.
            return Failure(id, ErrorCode.Unavailable);
        }
    }

    private async Task<IpcResponseFrame> DispatchAsync(IpcRequestFrame request, string caller, long epoch, CancellationToken ct)
    {
        var id = request.RequestId;
        switch (request.Command)
        {
            case EngineStart or EngineStop or EngineRestart or EngineReload:
                Read(request, Json.EmptyRequest);
                return Reply(id, await OperateEngineAsync(request.Command, epoch, ct));
            case ConfigSubmitRevision:
                return Reply(id, await SubmitAsync(Read(request, Json.ConfigSubmitRevisionRequest), epoch, ct));
            case ConfigRollback:
                return Reply(id, await RollbackAsync(Read(request, Json.ConfigRollbackRequest), epoch, ct));
            case SystemProxyRestore:
                Read(request, Json.EmptyRequest);
                return RestoreProxy(id);
            case AnchorApproveBaselineDigest:
                var approval = Read(request, Json.AnchorApproveBaselineDigestRequest);
                return Reply(id, _baseline.Approve(approval.DigestSha256Hex, caller, _clock.GetUtcNow()));
            case AnchorAdvanceAuditTip:
                var advance = Read(request, Json.AnchorAdvanceAuditTipRequest);
                return Reply(id, _audit.Advance(advance.NextSequence, advance.ExpectedPreviousHashHex, advance.NewTipHashHex,
                    _clock.GetUtcNow()));
            case GeodataGetStatus:
                Read(request, Json.EmptyRequest);
                return Reply(id, _assets.GetGeodataStatus(), Json.GeodataStatusResponse);
            case GeodataInstallStaged:
                var geo = Read(request, Json.GeodataInstallStagedRequest);
                return Reply(id, await _assets.InstallGeodataAsync(
                    geo.Kind,
                    geo.StagedSourcePath,
                    geo.ExpectedSha256Hex,
                    (bytes, token) => _runtime.ValidateStagedGeodataOfflineAsync(geo.Kind, bytes, token),
                    ct));
            case ProviderInstallStaged:
                var provider = Read(request, Json.ProviderInstallStagedRequest);
                return Reply(id, await _assets.InstallProviderAsync(
                    provider.ProviderKind,
                    provider.FileName,
                    provider.StagedSourcePath,
                    provider.ExpectedSha256Hex,
                    _revision.ActiveRevision,
                    (kind, bytes, token) => _runtime.ValidateStagedGeodataOfflineAsync(kind, bytes, token),
                    _runtime.ResolveVerifiedEngineDigestForGeodata,
                    ct));
            // SECURITY INVARIANT: INV-ROOT-CONTROLLER-ISOLATED
            // No caller-selected controller method, path, socket, or response body crosses this boundary.
            case EngineControllerGetVersion:
                Read(request, Json.EmptyRequest);
                var version = await _runtime.Controller.GetVersionAsync(ct);
                return version.IsSuccess ? Reply(id, new(version.Value), Json.EngineControllerVersionResponse)
                    : Failure(id, version.Error.Code);
            case EngineControllerListProxies:
                Read(request, Json.EmptyRequest);
                var snapshots = await _runtime.Controller.GetProxyGroupSnapshotsAsync(ct);
                if (snapshots.IsFailure)
                {
                    return Failure(id, snapshots.Error.Code);
                }

                var groupsMap = new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal);
                var selectedMap = new Dictionary<string, string>(StringComparer.Ordinal);
                foreach (var snapshot in snapshots.Value)
                {
                    groupsMap[snapshot.Name] = snapshot.Members;
                    if (!string.IsNullOrEmpty(snapshot.SelectedNow))
                    {
                        selectedMap[snapshot.Name] = snapshot.SelectedNow;
                    }
                }

                return Reply(id, new(groupsMap, selectedMap), Json.EngineControllerProxiesResponse);
            case EngineControllerSelectProxy:
                var select = Read(request, Json.EngineControllerSelectProxyRequest);
                return ValidName(select.GroupName) && ValidName(select.ProxyName)
                    ? Reply(id, await _runtime.Controller.SelectProxyAsync(select.GroupName, select.ProxyName, ct))
                    : Failure(id, ErrorCode.InvalidValue);
            case EngineControllerTestDelay:
                var probe = Read(request, Json.EngineControllerTestDelayRequest);
                if (!ValidName(probe.ExitName) || probe.TimeoutMilliseconds is < 500 or > 10000 ||
                    SafeHttpUrl.Create(probe.TestUrl).IsFailure)
                {
                    return Failure(id, ErrorCode.InvalidValue);
                }

                var delay = await _runtime.Controller.TestSingleExitDelayAsync(probe.ExitName, probe.TestUrl,
                    TimeSpan.FromMilliseconds(probe.TimeoutMilliseconds), ct);
                return delay.IsSuccess ? Reply(id, new(delay.Value), Json.EngineControllerDelayResponse)
                    : Failure(id, delay.Error.Code);
            default:
                return Failure(id, ErrorCode.Forbidden);
        }
    }

    private static bool ValidName(string text) =>
        ProxyName.Create(text).TryGetValue(out var name) && name.Value == text && text != "." &&
        !text.Contains('/') && !text.Contains('\\') && !text.Contains("..", StringComparison.Ordinal);

    private static T Read<T>(IpcRequestFrame request, JsonTypeInfo<T> type) where T : class =>
        JsonSerializer.Deserialize(request.PayloadJson ?? "{}", type) ?? throw new JsonException();

    private static IpcResponseFrame Reply<T>(string id, T? value, JsonTypeInfo<T> type) where T : class =>
        new(IpcSocketPolicy.ProtocolVersion, id, true, value is null ? "null" : JsonSerializer.Serialize(value, type));

    private static IpcResponseFrame Reply(string id, UnitResult result) =>
        result.IsSuccess ? new(IpcSocketPolicy.ProtocolVersion, id, true) : Failure(id, result.Error.Code);

    private static IpcResponseFrame Failure(string id, ErrorCode code) =>
        new(IpcSocketPolicy.ProtocolVersion, id, false, Error: new(code, code switch
        {
            ErrorCode.Forbidden => "Command not permitted.",
            ErrorCode.Conflict => "Operation conflicts with current state.",
            ErrorCode.ProtocolViolation => "Malformed request.",
            ErrorCode.InvalidValue => "Invalid request value.",
            ErrorCode.Timeout => "Operation timed out.",
            ErrorCode.SecurityViolation => "Integrity check failed.",
            ErrorCode.ValidationFailed => "Configuration verification failed.",
            ErrorCode.NotFound => "Requested resource unavailable.",
            _ => "Operation could not be verified.",
        }));

    private void PersistDesiredRunning(bool desiredRunning, long? expectedEpoch)
    {
        lock (_desiredStateLock)
        {
            if (expectedEpoch is { } epoch && !Current(epoch))
            {
                return;
            }

            if (!desiredRunning)
            {
                _desiredRunning = false;
            }

            _runState.Save(desiredRunning, _clock.GetUtcNow());
            _desiredRunning = desiredRunning;
        }
    }

    private void PersistDesiredRunningBestEffort(bool desiredRunning, long? expectedEpoch)
    {
        lock (_desiredStateLock)
        {
            if (expectedEpoch is { } epoch && !Current(epoch))
            {
                return;
            }

            if (!desiredRunning)
            {
                _desiredRunning = false;
            }

            try
            {
                _runState.Save(desiredRunning, _clock.GetUtcNow());
                _desiredRunning = desiredRunning;
            }
            catch (Exception ex)
            {
                RootDiagnosticLog.ReportFailure(
                    $"Failed to persist desired engine run state ({ex.GetType().Name}).",
                    emitToSystemLog: !_layout.IsSandbox);
            }
        }
    }

    public async Task StartRecoveredEngineIfDesiredAsync(CancellationToken ct = default)
    {
        await Task.Yield();
        const long startupEpoch = 0;
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, _shutdown.Token);
        try
        {
            await _operations.WaitAsync(linked.Token);
        }
        catch (OperationCanceledException)
        {
            return;
        }

        try
        {
            bool desired;
            lock (_desiredStateLock)
            {
                desired = _desiredRunning;
            }

            var revisionEligible = _revision.ActiveRevision > 0
                && (_revision.Phase is ConfigRevisionPhase.Committed or ConfigRevisionPhase.RolledBack
                    || (_revision.Phase == ConfigRevisionPhase.Idle
                        && string.Equals(_outcome?.LastOutcome, "Rejected", StringComparison.Ordinal)));

            if (linked.Token.IsCancellationRequested
                || !Current(startupEpoch)
                || !desired
                || !revisionEligible
                || _engine.Phase != EnginePhase.Stopped)
            {
                return;
            }

            var started = await OperateEngineAsync(EngineStart, startupEpoch, linked.Token, persistDesiredState: false);
            if (started.IsFailure && !linked.Token.IsCancellationRequested && Current(startupEpoch))
            {
                RootDiagnosticLog.ReportFailure(
                    $"Startup engine auto-start did not confirm ({started.Error.Code}).",
                    emitToSystemLog: !_layout.IsSandbox);
            }
        }
        catch (OperationCanceledException)
        {
            // Shutdown or caller cancellation stops startup recovery cleanly.
        }
        catch (Exception ex)
        {
            RootDiagnosticLog.ReportFailure(
                $"Startup engine auto-start failed ({ex.GetType().Name}).",
                emitToSystemLog: !_layout.IsSandbox);
        }
        finally
        {
            _operations.Release();
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _shutdown.Cancel();
        var unsealed = Unseal(new EmergencyUnseal("shutdown"));
        await _operations.WaitAsync();
        try
        {
            if (!(await StopAsync(false, Interlocked.Read(ref _unsealEpoch))).IsSuccess || unsealed.IsFailure)
            {
                throw new IOException("Supervisor shutdown could not be verified.");
            }
        }
        finally
        {
            _runtime.EngineProcessExited -= OnProcessExited;
            _operations.Release();
        }
    }
}
