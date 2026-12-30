using SwitchBoard.Kernel;
using SwitchBoard.Kernel.Fsm;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Internal.Connectivity;
using SwitchBoard.Network.Internal.Engine;
using SwitchBoard.Platform.Abstractions;
using SwitchBoard.Platform.Contracts.Access;

namespace SwitchBoard.Network.Application.Connectivity;

/// <summary>One monitor per daemon. The daemon schedules the two poll methods independently.</summary>
public sealed class NetworkMonitorHost(
    IRecoveryPolicyRepository policies,
    IFsmTransitionStore transitions,
    IEventStreamHub events,
    IRootSupervisorGateway supervisor,
    IRouteSurveyGateway routes,
    IPrimaryInterfaceObserver interfaces,
    IDirectPathProbe direct,
    TimeProvider clock,
    ISystemAuditRecorder? audit = null)
{
    public static readonly TimeSpan RouteInterval = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan ProbeTimeout = TimeSpan.FromSeconds(5);
    private readonly long _origin = clock.GetTimestamp();
    private readonly SemaphoreSlim _state = new(1, 1);
    private readonly SemaphoreSlim _mutations = new(1, 1);
    private readonly SemaphoreSlim _survey = new(1, 1);
    private readonly SemaphoreSlim _poll = new(1, 1);
    private HealthState _health = HealthState.Initial;
    private RecoveryState _recovery = RecoveryState.Initial;
    private RecoveryPolicy? _policy;
    private TimeSpan? _verifyUntil;
    private long _operation;
    private long _surveyStamp;
    private RouteSurveySnapshot? _cached;
    private bool _tripUnsaved;
    private long? _activePlannedOperation;
    private long? _observedGeneration;
    private long _policyGeneration;
    private HealthPhase? _lastSettledDiagnosis;
    private RecoveryPolicy Policy => _policy ?? throw new InvalidOperationException("Monitor was not initialized.");

    private FsmClock ReadClock() => new(clock.GetUtcNow(), clock.GetElapsedTime(_origin, clock.GetTimestamp()));

    public async ValueTask<UnitResult> InitializeAsync(CancellationToken cancellationToken = default)
    {
        await _state.WaitAsync(cancellationToken);
        try { return await InitializeLockedAsync(cancellationToken); }
        finally { _state.Release(); }
    }

    private async ValueTask<UnitResult> InitializeLockedAsync(CancellationToken ct)
    {
        if (_policy is null)
        {
            var loaded = await policies.LoadStateAsync(ct);
            if (loaded.IsFailure) return loaded.Error;
            _policy = loaded.Value?.Policy ?? RecoveryPolicy.CreateDefault(clock);
            var now = ReadClock();
            // SECURITY INVARIANT: INV-FSM-MONOTONIC
            // Before-origin stamps are valid. A future wall-clock stamp conservatively costs a full window.
            var actions = (loaded.Value?.ActionTimestampsUtc ?? [])
                .Select(at => at > now.UtcNow ? TimeSpan.Zero : now.UtcNow - at)
                .Where(age => age < RecoveryFsm.CircuitWindow)
                .Select(age => now.MonotonicNow - age).ToArray();
            _recovery = RecoveryState.Hydrate(_policy.Mode, _policy.CircuitTripped, actions);
        }

        if (_tripUnsaved)
        {
            var saved = await SaveAsync(_policy, _recovery, ReadClock(), ct);
            if (saved.IsFailure) return saved;
            _tripUnsaved = false;
        }
        return _health.Phase == HealthPhase.Uninitialized
            ? await HealthAsync(_recovery.Mode == RecoveryMode.Off
                ? new StopNetworkMonitoring() : new StartNetworkMonitoring(), ct)
            : UnitResult.Success();
    }

    public async ValueTask<Result<RecoveryStatusDto>> GetSnapshotAsync(CancellationToken cancellationToken = default)
    {
        await _state.WaitAsync(cancellationToken);
        try
        {
            var ready = await InitializeLockedAsync(cancellationToken);
            return ready.IsFailure ? ready.Error : Snapshot();
        }
        finally { _state.Release(); }
    }

    private RecoveryStatusDto Snapshot()
    {
        var now = ReadClock().MonotonicNow;
        var count = _recovery.ActionTimestampsMonotonic.Count(at => now - at < RecoveryFsm.CircuitWindow);
        return new(_recovery.Mode, _recovery.Phase.ToString(), _recovery.CircuitTripped,
            _recovery.EscalationLevel, count, _recovery.LastFault, Policy.UpdatedAtUtc,
            _health.Phase.ToString(), _health.DiagnosisDetail, _health.Probes.OrderBy(p => p.Key)
                .Select(p => new ProbeEvidenceDto(p.Key.ToString(), p.Value.LastReading?.ToString(),
                    p.Value.ConsecutiveFailures, p.Value.ConsecutiveSuccesses)).ToArray());
    }

    internal async ValueTask<Result<RecoveryStatusDto>> ChangePolicyAsync(
        RecoveryMode? mode, string actor, CancellationToken ct)
    {
        await _state.WaitAsync(ct);
        try
        {
            var ready = await InitializeLockedAsync(ct);
            if (ready.IsFailure) return ready.Error;
            var next = CopyPolicy();
            RecoveryEvent change;
            if (mode.HasValue)
            {
                var changed = next.ChangeMode(mode.Value, clock);
                if (changed.IsFailure) return changed.Error;
                change = new RecoveryModeChanged(mode.Value);
            }
            else
            {
                var reset = next.ResetCircuit(actor, clock);
                if (reset.IsFailure) return reset.Error;
                change = new RecoveryCircuitResetRequested(actor);
            }

            var previousMode = _recovery.Mode;
            var result = await RecoveryAsync(change, ct, next);
            if (result.IsSuccess || _recovery.Mode != previousMode)
            {
                _policyGeneration++;
            }
            if (_recovery.Mode == RecoveryMode.Off && _health.Phase != HealthPhase.Off)
            {
                var stopped = await HealthAsync(new StopNetworkMonitoring(), CancellationToken.None);
                if (result.IsSuccess && stopped.IsFailure) return stopped.Error;
            }
            else if (_recovery.Mode != RecoveryMode.Off && _health.Phase is HealthPhase.Uninitialized or HealthPhase.Off)
            {
                var started = await HealthAsync(new StartNetworkMonitoring(), CancellationToken.None);
                if (_activePlannedOperation is { } activeOp)
                {
                    var suppressed = await HealthAsync(new PlannedOperationStarted(activeOp), CancellationToken.None);
                    if (result.IsSuccess && suppressed.IsFailure) return suppressed.Error;
                }
                if (result.IsSuccess && started.IsFailure) return started.Error;
            }
            if (result.IsFailure) return result.Error;
            Publish("network.recovery", $"Recovery is {_recovery.Phase}.");
            return Snapshot();
        }
        finally { _state.Release(); }
    }

    private RecoveryPolicy CopyPolicy() =>
        RecoveryPolicy.Rehydrate(Policy.Id, Policy.Mode, Policy.CircuitTripped, Policy.UpdatedAtUtc);

    private ValueTask<UnitResult> SaveAsync(RecoveryPolicy policy, RecoveryState state, FsmClock now, CancellationToken ct) =>
        policies.SaveStateAsync(policy, state.ActionTimestampsMonotonic
            .Where(at => now.MonotonicNow - at < RecoveryFsm.CircuitWindow)
            .Select(at => now.UtcNow - (now.MonotonicNow - at)).ToArray(), ct);

    // One gate covers both lifecycle and revision changes. Suppression also fences an in-flight probe round.
    internal sealed class PlannedOperationLease(NetworkMonitorHost host, long operationId, bool configuration) : IAsyncDisposable
    {
        private int _disposed;

        public ValueTask DisposeAsync() =>
            Interlocked.Exchange(ref _disposed, 1) == 0
                ? host.ReleasePlannedAsync(operationId, configuration)
                : ValueTask.CompletedTask;
    }

    internal async ValueTask<Result<PlannedOperationLease>> BeginPlannedAsync(
        bool configuration, bool failImmediatelyIfBusy, CancellationToken ct)
    {
        if (failImmediatelyIfBusy)
        {
            if (!await _mutations.WaitAsync(0, ct))
            {
                return new ConflictError("Another network operation is already in progress.");
            }
        }
        else
        {
            await _mutations.WaitAsync(ct);
        }

        long id = 0;
        var handedOff = false;
        try
        {
            await _state.WaitAsync(ct);
            try
            {
                var ready = await InitializeLockedAsync(ct);
                if (ready.IsFailure) return ready.Error;
                id = ++_operation;
                _activePlannedOperation = id;
                if (configuration)
                {
                    var locked = await RecoveryAsync(new ConfigMutationLockChanged(true), ct);
                    if (locked.IsFailure) return locked.Error;
                }
                if (_recovery.Mode != RecoveryMode.Off && _health.Phase is not (HealthPhase.Uninitialized or HealthPhase.Off))
                {
                    var started = await HealthAsync(new PlannedOperationStarted(id), ct);
                    if (started.IsFailure) return started.Error;
                }
            }
            finally { _state.Release(); }

            handedOff = true;
            return new PlannedOperationLease(this, id, configuration);
        }
        finally
        {
            if (!handedOff) await ReleasePlannedAsync(id, configuration);
        }
    }

    internal async ValueTask<Result<T>> PlannedAsync<T>(bool configuration,
        Func<CancellationToken, ValueTask<Result<T>>> execute, CancellationToken ct)
    {
        var begun = await BeginPlannedAsync(configuration, failImmediatelyIfBusy: false, ct);
        if (begun.IsFailure) return begun.Error;
        await using (begun.Value)
        {
            return await execute(ct);
        }
    }

    private async ValueTask ReleasePlannedAsync(long id, bool configuration)
    {
        try
        {
            if (id > 0) await EndPlannedAsync(id, configuration);
        }
        finally { _mutations.Release(); }
    }

    private async ValueTask EndPlannedAsync(long id, bool configuration)
    {
        await _state.WaitAsync();
        try
        {
            try
            {
                if (_activePlannedOperation == id) _activePlannedOperation = null;
                if (_health.ActivePlannedOperationId == id)
                {
                    var ended = await HealthAsync(new PlannedOperationEnded(id, _health.EngineGeneration), CancellationToken.None);
                    if (ended.IsFailure) Publish("network.alert", "Could not record the end of a planned operation.");
                }
            }
            finally
            {
                if (configuration && _recovery.ConfigMutationInProgress)
                {
                    var released = await RecoveryAsync(new ConfigMutationLockChanged(false), CancellationToken.None);
                    if (released.IsFailure) Publish("network.alert", "Could not record release of the configuration lock.");
                }
            }
        }
        finally { _state.Release(); }
    }

    internal async ValueTask<UnitResult> ManualSelectionAsync(Func<CancellationToken, ValueTask<UnitResult>> select,
        CancellationToken ct)
    {
        await _mutations.WaitAsync(ct);
        try
        {
            await _state.WaitAsync(ct);
            try
            {
                var ready = await InitializeLockedAsync(ct);
                if (ready.IsFailure) return ready;
                var result = await select(ct);
                if (result.IsFailure) return result;
                return await RecoveryAsync(new OperatorManualOverride(), CancellationToken.None);
            }
            finally { _state.Release(); }
        }
        finally { _mutations.Release(); }
    }

    public async ValueTask<Result<RouteSurveySnapshot>> PollRoutesOnceAsync(CancellationToken cancellationToken = default)
    {
        await _survey.WaitAsync(cancellationToken);
        try
        {
            if (_cached is not null && clock.GetElapsedTime(_surveyStamp, clock.GetTimestamp()) < RouteInterval)
                return _cached;
            using var deadline = new CancellationTokenSource(ProbeTimeout, clock);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token, cancellationToken);
            try
            {
                const int limit = 2048;
                var read = await routes.ObserveStructuredRoutesAsync(limit, linked.Token);
                if (read.IsFailure) return read.Error;
                if (read.Value.Routes.Count > limit) return new ProtocolViolationError("Route survey exceeded its bound.");
                _cached = read.Value with { Routes = Array.AsReadOnly(read.Value.Routes.ToArray()) };
                _surveyStamp = clock.GetTimestamp();
                return _cached;
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                return new TimeoutError("Route observation timed out.");
            }
        }
        finally { _survey.Release(); }
    }

    public async ValueTask<UnitResult> PollHealthOnceAsync(CancellationToken cancellationToken = default)
    {
        if (!await _poll.WaitAsync(0, cancellationToken)) return UnitResult.Success();
        try
        {
            long generation;
            long policyGeneration;
            await _state.WaitAsync(cancellationToken);
            try
            {
                var ready = await InitializeLockedAsync(cancellationToken);
                if (ready.IsFailure || _recovery.Mode == RecoveryMode.Off
                    || _health.Phase is HealthPhase.Off or HealthPhase.Uninitialized
                    || _health.ActivePlannedOperationId.HasValue || _activePlannedOperation.HasValue)
                    return ready;
                generation = _health.NetworkGeneration;
                policyGeneration = _policyGeneration;
            }
            finally { _state.Release(); }

            var linkTask = interfaces.ObservePrimaryInterfaceAsync(cancellationToken).AsTask();
            var directTask = direct.ProbeDirectPathAsync(ProbeTimeout, cancellationToken).AsTask();
            var statusTask = supervisor.GetStatusAsync(cancellationToken).AsTask();
            await Task.WhenAll(linkTask, directTask, statusTask);
            var link = await linkTask;
            var path = await directTask;
            var status = await statusTask;
            var running = status.IsSuccess && status.Value.EnginePhase == EnginePhase.Running;
            var controller = ProbeOutcome.NotApplicable;
            if (running && status.Value.InFlightRevision is null)
            {
                var version = await supervisor.GetVersionAsync(cancellationToken);
                controller = version.IsSuccess ? ProbeOutcome.Up : ProbeOutcome.Inconclusive;
                if (version.IsFailure && version.Error.Code is ErrorCode.Timeout or ErrorCode.Unavailable)
                {
                    // A lost supervisor is not evidence of a failed local controller.
                    var confirmed = await supervisor.GetStatusAsync(cancellationToken);
                    if (confirmed.IsSuccess && confirmed.Value.EngineGeneration == status.Value.EngineGeneration
                        && confirmed.Value.EnginePhase == EnginePhase.Running && confirmed.Value.InFlightRevision is null)
                        controller = ProbeOutcome.Down;
                    status = confirmed;
                }
            }

            await _state.WaitAsync(cancellationToken);
            try
            {
                if (generation != _health.NetworkGeneration || _health.ActivePlannedOperationId.HasValue
                    || _activePlannedOperation.HasValue || _policyGeneration != policyGeneration
                    || _recovery.Mode == RecoveryMode.Off || _health.Phase is HealthPhase.Off or HealthPhase.Uninitialized)
                    return UnitResult.Success();

                // A process change outside a local planned operation invalidates old failure streaks too.
                if (status.IsSuccess) _observedGeneration ??= status.Value.EngineGeneration;
                if (status.IsSuccess && _observedGeneration != status.Value.EngineGeneration)
                {
                    var id = ++_operation;
                    var start = await HealthAsync(new PlannedOperationStarted(id), CancellationToken.None);
                    var end = await HealthAsync(new PlannedOperationEnded(id,
                        Math.Max(_health.EngineGeneration, status.Value.EngineGeneration)), CancellationToken.None);
                    if (start.IsFailure) return start;
                    if (end.IsFailure) return end;
                    _observedGeneration = status.Value.EngineGeneration;
                    generation = _health.NetworkGeneration;
                }
                var process = status.IsFailure ? ProbeOutcome.Inconclusive : status.Value.EnginePhase switch
                {
                    EnginePhase.Running => ProbeOutcome.Up,
                    EnginePhase.Crashed or EnginePhase.Faulted => ProbeOutcome.Down,
                    _ => ProbeOutcome.NotApplicable,
                };
                ProbeSampled[] samples =
                [
                    new(ProbeKind.LinkPrimary, link.IsFailure ? ProbeOutcome.Inconclusive :
                        link.Value.LinkUp ? ProbeOutcome.Up : ProbeOutcome.Down, NetworkGeneration: generation),
                    new(ProbeKind.EngineProcess, process, NetworkGeneration: generation),
                    new(ProbeKind.EngineController, controller, NetworkGeneration: generation),
                    new(ProbeKind.DirectPath, path.IsSuccess ? path.Value : ProbeOutcome.Inconclusive, NetworkGeneration: generation),
                ];
                foreach (var sample in samples)
                {
                    var recorded = await HealthAsync(sample, cancellationToken);
                    if (recorded.IsFailure) return recorded;
                }

                var now = ReadClock().MonotonicNow;
                if (_recovery.Phase == RecoveryPhase.VerifyingRecovery)
                {
                    if (now >= _verifyUntil) return await RecoveryAsync(new RecoveryVerifyTimerElapsed(), cancellationToken);
                    if (_health.Phase == HealthPhase.Healthy && process == ProbeOutcome.Up && controller == ProbeOutcome.Up
                        && status.IsSuccess && status.Value.InFlightRevision is null && status.Value.LastOutcomeName != "Pending"
                        && link.IsSuccess && link.Value.LinkUp && path.IsSuccess && path.Value == ProbeOutcome.Up)
                        return await RecoveryAsync(new RecoveryConfirmed(), cancellationToken);
                    return UnitResult.Success();
                }
                if (_recovery.Phase == RecoveryPhase.Cooldown && now >= _recovery.CooldownUntilMonotonic)
                {
                    var elapsed = await RecoveryAsync(new RecoveryCooldownElapsed(), cancellationToken);
                    if (elapsed.IsFailure) return elapsed;
                }

                if (_recovery.Phase is not (RecoveryPhase.Watching or RecoveryPhase.Armed)) return UnitResult.Success();
                if (status.IsFailure || status.Value.InFlightRevision is not null || status.Value.LastOutcomeName == "Pending" ||
                    status.Value.RevisionPhase is not (ConfigRevisionPhase.Committed or ConfigRevisionPhase.Idle or ConfigRevisionPhase.RolledBack))
                    return UnitResult.Success();

                // SECURITY INVARIANT: INV-DIRECT-BEFORE-RESTART
                // A stale diagnosis, planned stop, binary fault or guard teardown cannot authorize a restart.
                if (_health.Phase == HealthPhase.EngineUnreachable && _recovery.Mode == RecoveryMode.Auto)
                {
                    if (status.Value.ActiveRevision <= 0 || status.Value.FaultKind != EngineFaultKind.None ||
                        status.Value.GuardPhase is GuardPhase.Unsealing or GuardPhase.FaultedOpen or GuardPhase.Activating ||
                        !(status.Value.EnginePhase == EnginePhase.Crashed ||
                            (process == ProbeOutcome.Up && controller == ProbeOutcome.Down &&
                             _health.Probes[ProbeKind.EngineController] is { IsDropped: true, IsSustained: true })))
                        return UnitResult.Success();
                }

                return await RecoveryAsync(new RecoveryDiagnosisSettled(_health.Phase), cancellationToken);
            }
            finally { _state.Release(); }
        }
        finally { _poll.Release(); }
    }

    private async ValueTask<UnitResult> HealthAsync(HealthEvent evt, CancellationToken ct)
    {
        var previous = _health;
        var step = NetworkHealthFsm.Step(previous, evt, ReadClock());
        _health = step.NextState;
        var recorded = ShouldRecordHealthTransition(previous, evt, step)
            ? await transitions.RecordAsync(step.Record, ct)
            : UnitResult.Success();
        foreach (var effect in step.Effects.OfType<EmitDiagnosisChangedEffect>())
            Publish("network.diagnosis", effect.Detail);
        return recorded;
    }

    private static bool ShouldRecordHealthTransition(
        HealthState previous, HealthEvent evt, TransitionResult<HealthState, HealthEffect> step) =>
        !step.Accepted
        || step.Record.FromState != step.Record.ToState
        || step.Effects.Count > 0
        || !string.Equals(previous.DiagnosisDetail, step.NextState.DiagnosisDetail, StringComparison.Ordinal)
        || (evt is ProbeSampled sample
            && (sample.Outcome is ProbeOutcome.Down or ProbeOutcome.Hijacked
                || previous.Probes.GetValueOrDefault(sample.Probe)?.LastReading
                   != step.NextState.Probes.GetValueOrDefault(sample.Probe)?.LastReading));

    private async ValueTask<UnitResult> RecoveryAsync(RecoveryEvent evt, CancellationToken ct, RecoveryPolicy? policy = null)
    {
        var previous = _recovery;
        var now = ReadClock();
        var step = RecoveryFsm.Step(previous, evt, now);
        var next = step.NextState;
        var dispatch = step.Effects.OfType<DispatchRecoveryActionEffect>().SingleOrDefault();
        var proposed = step.Effects.OfType<RecordProposedActionEffect>().SingleOrDefault();
        var record = proposed is null ? step.Record : step.Record with
        {
            Detail = $"Proposed level {proposed.EscalationLevel} for {proposed.Fault}."
        };
        var diagnosisChanged = evt is RecoveryDiagnosisSettled settled && _lastSettledDiagnosis != settled.Diagnosis;
        var shouldRecord = !step.Accepted
            || record.FromState != record.ToState
            || step.Effects.Count > 0
            || diagnosisChanged
            || !string.Equals(previous.LastFault, next.LastFault, StringComparison.Ordinal)
            || previous.EscalationLevel != next.EscalationLevel
            || previous.ConfigMutationInProgress != next.ConfigMutationInProgress;
        if (evt is ConfigMutationLockChanged or OperatorManualOverride) _recovery = next;
        var recorded = shouldRecord ? await transitions.RecordAsync(record, ct) : UnitResult.Success();
        if (!step.Accepted) return recorded;
        if (evt is RecoveryDiagnosisSettled settledAccepted && recorded.IsSuccess)
            _lastSettledDiagnosis = settledAccepted.Diagnosis;
        else if (evt is RecoveryModeChanged)
            _lastSettledDiagnosis = null;
        var tripping = next.CircuitTripped && !previous.CircuitTripped;
        if (tripping)
        {
            policy = CopyPolicy();
            var trip = policy.TripCircuit(clock);
            if (trip.IsFailure) return trip.Error;
            _policy = policy;
            _recovery = next;
            _tripUnsaved = true;
            foreach (var alert in step.Effects.OfType<PublishRecoveryCriticalAlertEffect>())
                Publish("network.alert", alert.Message);
        }
        if (recorded.IsFailure && !tripping && evt is not RecoveryActionSucceeded) return recorded;
        if (policy is not null || dispatch is not null)
        {
            // SECURITY INVARIANT: INV-FSM-MONOTONIC
            // Reserve the action durably before crossing the process boundary, even on a lost reply.
            var saved = await SaveAsync(policy ?? Policy, next, now, ct);
            if (saved.IsFailure) return saved;
            if (policy is not null) _policy = policy;
            if (tripping) _tripUnsaved = false;
        }

        _recovery = next;
        Error? auditAppendFailure = null;
        foreach (var effect in step.Effects)
        {
            switch (effect)
            {
                case StartVerifyRecoveryTimerEffect timer: _verifyUntil = now.MonotonicNow + timer.Duration; break;
                case CancelVerifyRecoveryTimerEffect or CancelRecoveryTimersEffect: _verifyUntil = null; break;
                case RecordProposedActionEffect proposal:
                    Publish("network.recovery.proposed", $"Level {proposal.EscalationLevel} for {proposal.Fault}.");
                    break;
                case RecordRecoveryAuditEffect recoveryAudit when audit is not null:
                    var audited = await audit.RecordSystemEventAsync(ControlActionKind.RecoveryActionRecorded,
                        $"recovery:{recoveryAudit.Action}",
                        succeeded: recoveryAudit.Action is not ("RecoveryActionFailed" or "RecoveryCircuitOpened"),
                        recoveryAudit.Detail, CancellationToken.None);
                    if (audited.IsFailure)
                    {
                        auditAppendFailure ??= audited.Error;
                        events.Publish(new("network.audit.degraded", AccessPermission.Administer,
                            clock.GetUtcNow(), "Recovery audit append failed."));
                    }
                    else if (!audited.Value)
                    {
                        events.Publish(new("network.audit.degraded", AccessPermission.Administer,
                            clock.GetUtcNow(), "Recovery audit anchor lagged."));
                    }
                    break;
            }
        }
        if (dispatch is null) return recorded.IsFailure ? recorded : auditAppendFailure is not null ? auditAppendFailure : UnitResult.Success();

        // SECURITY INVARIANT: PRES-AUDIT-CHAIN
        // Fail closed: never dispatch an autonomous privileged recovery action if its audit trail append failed.
        if (auditAppendFailure is not null)
        {
            var withheld = await RecoveryAsync(
                new RecoveryActionFailed("Audit trail append failed; autonomous recovery withheld.", dispatch.OperationId),
                CancellationToken.None);
            return withheld.IsFailure ? withheld : auditAppendFailure;
        }

        // Once reserved, always deliver a completion event, including on cancellation.
        UnitResult action;
        try
        {
            action = dispatch.ActionKind switch
            {
                RecoveryActionKind.RestartEngine => await supervisor.RestartEngineAsync(ct),
                RecoveryActionKind.ReloadEngine => await supervisor.ReloadEngineAsync(ct),
                _ => new UnavailableError("No verified alternate exit is available."),
            };
        }
        catch (OperationCanceledException)
        {
            action = new TimeoutError("Recovery action was not confirmed.");
        }
        RecoveryEvent completion = action.IsSuccess
            ? new RecoveryActionSucceeded(dispatch.OperationId)
            : new RecoveryActionFailed("Recovery action was not confirmed.", dispatch.OperationId);
        return await RecoveryAsync(completion, CancellationToken.None);
    }

    private void Publish(string kind, string summary) =>
        events.Publish(new(kind, AccessPermission.Observe, clock.GetUtcNow(), summary));
}
