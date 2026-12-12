using SwitchBoard.Kernel.Fsm;
using SwitchBoard.Network.Contracts.Configuration;

namespace SwitchBoard.Network.Domain.Engine;

public enum ConfigRevisionPhase
{
    Idle = 1,
    Staging = 2,
    Validating = 3,
    Applying = 4,
    Verifying = 5,
    Committed = 6,
    RollingBack = 7,
    RolledBack = 8,
    RollbackFailed = 9,
}

public sealed record ConfigRevisionState(
    ConfigRevisionPhase Phase,
    long OperationId = 0,
    long ActiveRevision = 0,
    long PreviousGoodRevision = 0,
    long? InFlightRevision = null,
    bool InFlightRequiresRestart = false,
    bool EngineFaultedForRepair = false,
    bool LiveHealthObserved = false,
    long? RollbackTargetRevision = null,
    string? LastFailureReason = null)
{
    public static ConfigRevisionState Initial { get; } = new(ConfigRevisionPhase.Idle);
}

public abstract record ConfigRevisionEvent;

public sealed record SubmitRevision(
    long OperationId,
    long Revision,
    long ExpectedActiveRevision,
    string ContentDigest,
    bool RequiresRestart,
    bool EngineFaultedForRepair = false) : ConfigRevisionEvent;
public sealed record RevisionFilesWritten(long OperationId) : ConfigRevisionEvent;
public sealed record RevisionStageFailed(long OperationId, string Reason) : ConfigRevisionEvent;
public sealed record RevisionValidationPassed(long OperationId) : ConfigRevisionEvent;
public sealed record RevisionValidationFailed(long OperationId, string Reason) : ConfigRevisionEvent;
public sealed record RevisionApplySucceeded(long OperationId) : ConfigRevisionEvent;
public sealed record RevisionApplyFailed(long OperationId, string Reason) : ConfigRevisionEvent;
public sealed record RevisionLiveCheckPassed(long OperationId) : ConfigRevisionEvent;
public sealed record RevisionVerifyTimerElapsed(long OperationId) : ConfigRevisionEvent;
public sealed record RevisionLiveCheckFailed(long OperationId, string Reason) : ConfigRevisionEvent;
public sealed record RevisionRollbackRequested(long OperationId, long? TargetRevision = null) : ConfigRevisionEvent;
public sealed record RevisionRollbackCompleted(long OperationId) : ConfigRevisionEvent;
public sealed record RevisionRollbackFailed(long OperationId, string Reason) : ConfigRevisionEvent;

public abstract record ConfigRevisionEffect;

public sealed record VerifyCompiledConfigEffect(long Revision) : ConfigRevisionEffect;
public sealed record WriteImmutableRevisionEffect(long Revision) : ConfigRevisionEffect;
public sealed record ValidateEngineConfigEffect(long Revision) : ConfigRevisionEffect;
public sealed record DeleteStagingDirEffect(long Revision) : ConfigRevisionEffect;
public sealed record NotifyRevisionRejectedEffect(long Revision, string Reason) : ConfigRevisionEffect;
public sealed record SwapActiveSymlinkAtomicEffect(long Revision) : ConfigRevisionEffect;
public sealed record RequestEngineRepairStartEffect(long Revision, long OperationId) : ConfigRevisionEffect;
public sealed record RequestEngineRestartEffect(long OperationId) : ConfigRevisionEffect;
public sealed record RequestEngineHotReloadEffect(long OperationId) : ConfigRevisionEffect;
public sealed record RequestEngineStopEffect : ConfigRevisionEffect;
public sealed record StartLiveVerifyTimerEffect(long OperationId, TimeSpan Duration) : ConfigRevisionEffect;
public sealed record CancelLiveVerifyTimerEffect : ConfigRevisionEffect;
public sealed record UpdateLkgSymlinkAtomicEffect(long Revision) : ConfigRevisionEffect;
public sealed record PruneOldRevisionsEffect(int KeepCount) : ConfigRevisionEffect;
public sealed record NotifyRevisionCommittedEffect(long Revision) : ConfigRevisionEffect;
public sealed record RecordRollbackAuditEffect(long FromRevision, long ToRevision, string Reason) : ConfigRevisionEffect;
public sealed record NotifyRevisionRolledBackEffect(long Revision) : ConfigRevisionEffect;
public sealed record NotifyConfigEngineFaultedEffect(string Reason) : ConfigRevisionEffect;

/// <summary>
/// Pure total FSM owning atomic staged configuration revisions, CAS active-revision checks,
/// positive 15-second live verification, fault-repair dispatch, and last-known-good rollback.
/// </summary>
public static class ConfigRevisionFsm
{
    public const string Name = "ConfigRevisionFsm";
    public const int PruneKeepCount = 20;

    // SECURITY INVARIANT: INV-FSM-MONOTONIC
    // Live verification window is tracked on the monotonic clock before any revision can commit.
    public static readonly TimeSpan LiveVerifyWindow = TimeSpan.FromSeconds(15);

    // SECURITY INVARIANT: INV-FSM-TOTAL
    public static TransitionResult<ConfigRevisionState, ConfigRevisionEffect> Step(
        ConfigRevisionState state,
        ConfigRevisionEvent evt,
        FsmClock clock)
    {
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(evt);

        var eventName = evt.GetType().Name;
        var fromName = state.Phase.ToString();

        if (evt is SubmitRevision submit)
        {
            return HandleSubmitRevision(state, submit, fromName, eventName, clock);
        }

        return (state.Phase, evt) switch
        {
            (ConfigRevisionPhase.Staging, RevisionFilesWritten written)
                when written.OperationId == state.OperationId && state.InFlightRevision is { } rev => Accept(
                state with { Phase = ConfigRevisionPhase.Validating },
                fromName,
                eventName,
                clock,
                [new ValidateEngineConfigEffect(rev)]),

            (ConfigRevisionPhase.Staging, RevisionStageFailed failed)
                when failed.OperationId == state.OperationId && state.InFlightRevision is { } rev => Accept(
                state with
                {
                    Phase = ConfigRevisionPhase.Idle,
                    InFlightRevision = null,
                    EngineFaultedForRepair = false,
                    LiveHealthObserved = false,
                    LastFailureReason = failed.Reason,
                },
                fromName,
                eventName,
                clock,
                [new DeleteStagingDirEffect(rev), new NotifyRevisionRejectedEffect(rev, failed.Reason)]),

            (ConfigRevisionPhase.Validating, RevisionValidationPassed passed)
                when passed.OperationId == state.OperationId && state.InFlightRevision is { } rev => Accept(
                state with { Phase = ConfigRevisionPhase.Applying },
                fromName,
                eventName,
                clock,
                [
                    new SwapActiveSymlinkAtomicEffect(rev),
                    state.EngineFaultedForRepair
                        ? new RequestEngineRepairStartEffect(rev, passed.OperationId)
                        : state.InFlightRequiresRestart
                            ? new RequestEngineRestartEffect(passed.OperationId)
                            : new RequestEngineHotReloadEffect(passed.OperationId),
                ]),

            (ConfigRevisionPhase.Validating, RevisionValidationFailed failed)
                when failed.OperationId == state.OperationId && state.InFlightRevision is { } rev => Accept(
                state with
                {
                    Phase = ConfigRevisionPhase.Idle,
                    InFlightRevision = null,
                    EngineFaultedForRepair = false,
                    LiveHealthObserved = false,
                    LastFailureReason = failed.Reason,
                },
                fromName,
                eventName,
                clock,
                [new DeleteStagingDirEffect(rev), new NotifyRevisionRejectedEffect(rev, failed.Reason)]),

            (ConfigRevisionPhase.Applying, RevisionApplySucceeded succeeded)
                when succeeded.OperationId == state.OperationId && state.InFlightRevision is not null => Accept(
                state with
                {
                    Phase = ConfigRevisionPhase.Verifying,
                    LiveHealthObserved = false,
                },
                fromName,
                eventName,
                clock,
                [new StartLiveVerifyTimerEffect(succeeded.OperationId, LiveVerifyWindow)]),

            (ConfigRevisionPhase.Applying, RevisionApplyFailed failed)
                when failed.OperationId == state.OperationId && state.InFlightRevision is { } rev =>
                HandlePostSwapFailure(state, rev, failed.Reason, fromName, eventName, clock, cancelVerifyTimer: false),

            (ConfigRevisionPhase.Verifying, RevisionLiveCheckPassed passed)
                when passed.OperationId == state.OperationId && state.InFlightRevision is not null => Accept(
                state with { LiveHealthObserved = true },
                fromName,
                eventName,
                clock,
                []),

            (ConfigRevisionPhase.Verifying, RevisionVerifyTimerElapsed elapsed)
                when elapsed.OperationId == state.OperationId && state.InFlightRevision is { } rev =>
                HandleVerifyTimerElapsed(state, rev, fromName, eventName, clock),

            (ConfigRevisionPhase.Verifying, RevisionLiveCheckFailed failed)
                when failed.OperationId == state.OperationId && state.InFlightRevision is { } rev =>
                HandlePostSwapFailure(state, rev, failed.Reason, fromName, eventName, clock, cancelVerifyTimer: true),

            (ConfigRevisionPhase.Verifying, RevisionRollbackRequested req)
                when req.OperationId > state.OperationId && state.ActiveRevision > 0 => BeginRollback(
                state,
                req.OperationId,
                state.InFlightRevision ?? state.ActiveRevision,
                state.ActiveRevision,
                "Operator requested rollback during live verification",
                fromName,
                eventName,
                clock,
                cancelVerifyTimer: true),

            (ConfigRevisionPhase.Idle or ConfigRevisionPhase.Committed or ConfigRevisionPhase.RolledBack, RevisionRollbackRequested req)
                when req.OperationId > state.OperationId && ResolveRollbackTarget(state, req.TargetRevision) is { } target => BeginRollback(
                state,
                req.OperationId,
                state.ActiveRevision,
                target,
                "Operator requested config rollback",
                fromName,
                eventName,
                clock,
                cancelVerifyTimer: false),

            (ConfigRevisionPhase.RollingBack, RevisionRollbackCompleted completed)
                when completed.OperationId == state.OperationId && state.RollbackTargetRevision is { } target => Accept(
                state with
                {
                    Phase = ConfigRevisionPhase.RolledBack,
                    ActiveRevision = target,
                    InFlightRevision = null,
                    EngineFaultedForRepair = false,
                    LiveHealthObserved = false,
                    RollbackTargetRevision = null,
                },
                fromName,
                eventName,
                clock,
                [new NotifyRevisionRolledBackEffect(target)]),

            (ConfigRevisionPhase.RollingBack, RevisionRollbackFailed failed)
                when failed.OperationId == state.OperationId => Accept(
                state with
                {
                    Phase = ConfigRevisionPhase.RollbackFailed,
                    InFlightRevision = null,
                    EngineFaultedForRepair = false,
                    LiveHealthObserved = false,
                    RollbackTargetRevision = null,
                    LastFailureReason = failed.Reason,
                },
                fromName,
                eventName,
                clock,
                [new NotifyConfigEngineFaultedEffect(failed.Reason)]),

            _ => Reject(state, fromName, eventName, clock, $"Event {eventName} is not valid in phase {fromName}."),
        };
    }

    private static TransitionResult<ConfigRevisionState, ConfigRevisionEffect> HandleSubmitRevision(
        ConfigRevisionState state,
        SubmitRevision submit,
        string fromName,
        string eventName,
        FsmClock clock)
    {
        if (state.Phase is not (ConfigRevisionPhase.Idle
            or ConfigRevisionPhase.Committed
            or ConfigRevisionPhase.RolledBack
            or ConfigRevisionPhase.RollbackFailed))
        {
            return Reject(state, fromName, eventName, clock, "Revision already in flight.");
        }

        if (submit.OperationId <= state.OperationId)
        {
            return Reject(state, fromName, eventName, clock, "Stale or non-monotonic operation ID.");
        }

        if (submit.ExpectedActiveRevision != state.ActiveRevision)
        {
            return Reject(
                state,
                fromName,
                eventName,
                clock,
                $"CAS mismatch: expected active revision {submit.ExpectedActiveRevision}, actual {state.ActiveRevision}.");
        }

        if (submit.Revision <= state.ActiveRevision)
        {
            return Reject(state, fromName, eventName, clock, "Stale or non-monotonic revision.");
        }

        if (!IsSha256Hex(submit.ContentDigest))
        {
            return Reject(state, fromName, eventName, clock, "Revision content digest must be 64 lowercase hexadecimal characters.");
        }

        return Accept(
            state with
            {
                Phase = ConfigRevisionPhase.Staging,
                OperationId = submit.OperationId,
                InFlightRevision = submit.Revision,
                InFlightRequiresRestart = submit.RequiresRestart,
                EngineFaultedForRepair = submit.EngineFaultedForRepair,
                LiveHealthObserved = false,
                RollbackTargetRevision = null,
                LastFailureReason = null,
            },
            fromName,
            eventName,
            clock,
            [new VerifyCompiledConfigEffect(submit.Revision), new WriteImmutableRevisionEffect(submit.Revision)]);
    }

    private static TransitionResult<ConfigRevisionState, ConfigRevisionEffect> HandleVerifyTimerElapsed(
        ConfigRevisionState state,
        long rev,
        string fromName,
        string eventName,
        FsmClock clock)
    {
        if (state.LiveHealthObserved)
        {
            var nextPreviousGood = state.ActiveRevision > 0
                ? state.ActiveRevision
                : state.PreviousGoodRevision;

            return Accept(
                state with
                {
                    Phase = ConfigRevisionPhase.Committed,
                    ActiveRevision = rev,
                    PreviousGoodRevision = nextPreviousGood,
                    InFlightRevision = null,
                    EngineFaultedForRepair = false,
                    LiveHealthObserved = false,
                    RollbackTargetRevision = null,
                    LastFailureReason = null,
                },
                fromName,
                eventName,
                clock,
                [
                    new CancelLiveVerifyTimerEffect(),
                    new UpdateLkgSymlinkAtomicEffect(rev),
                    new PruneOldRevisionsEffect(PruneKeepCount),
                    new NotifyRevisionCommittedEffect(rev),
                ]);
        }

        return HandlePostSwapFailure(
            state,
            rev,
            "Live verification window elapsed without positive live health confirmation",
            fromName,
            eventName,
            clock,
            cancelVerifyTimer: true);
    }

    private static TransitionResult<ConfigRevisionState, ConfigRevisionEffect> HandlePostSwapFailure(
        ConfigRevisionState state,
        long rev,
        string reason,
        string fromName,
        string eventName,
        FsmClock clock,
        bool cancelVerifyTimer)
    {
        if (state.ActiveRevision > 0)
        {
            return BeginRollback(
                state,
                state.OperationId,
                rev,
                state.ActiveRevision,
                reason,
                fromName,
                eventName,
                clock,
                cancelVerifyTimer);
        }

        var effects = new List<ConfigRevisionEffect>();
        if (cancelVerifyTimer)
        {
            effects.Add(new CancelLiveVerifyTimerEffect());
        }

        effects.Add(new RequestEngineStopEffect());
        effects.Add(new NotifyRevisionRejectedEffect(rev, reason));

        return Accept(
            state with
            {
                Phase = ConfigRevisionPhase.Idle,
                ActiveRevision = 0,
                PreviousGoodRevision = 0,
                InFlightRevision = null,
                EngineFaultedForRepair = false,
                LiveHealthObserved = false,
                RollbackTargetRevision = null,
                LastFailureReason = reason,
            },
            fromName,
            eventName,
            clock,
            effects);
    }

    private static long? ResolveRollbackTarget(ConfigRevisionState state, long? requestedTarget)
    {
        var target = requestedTarget ?? state.PreviousGoodRevision;
        return target > 0 && target != state.ActiveRevision ? target : null;
    }

    private static TransitionResult<ConfigRevisionState, ConfigRevisionEffect> BeginRollback(
        ConfigRevisionState state,
        long operationId,
        long fromRevision,
        long targetRevision,
        string reason,
        string fromName,
        string eventName,
        FsmClock clock,
        bool cancelVerifyTimer)
    {
        var effects = new List<ConfigRevisionEffect>();
        if (cancelVerifyTimer)
        {
            effects.Add(new CancelLiveVerifyTimerEffect());
        }

        effects.Add(new SwapActiveSymlinkAtomicEffect(targetRevision));
        effects.Add(new RequestEngineRestartEffect(operationId));
        effects.Add(new RecordRollbackAuditEffect(fromRevision, targetRevision, reason));

        return Accept(
            state with
            {
                Phase = ConfigRevisionPhase.RollingBack,
                OperationId = operationId,
                EngineFaultedForRepair = false,
                LiveHealthObserved = false,
                RollbackTargetRevision = targetRevision,
                LastFailureReason = reason,
            },
            fromName,
            eventName,
            clock,
            effects);
    }

    private static bool IsSha256Hex(string? value)
    {
        if (value is null || value.Length != NetworkLimits.DigestHexLength)
        {
            return false;
        }

        foreach (var ch in value)
        {
            if (ch is not ((>= '0' and <= '9') or (>= 'a' and <= 'f')))
            {
                return false;
            }
        }

        return true;
    }

    private static TransitionResult<ConfigRevisionState, ConfigRevisionEffect> Accept(
        ConfigRevisionState next,
        string fromName,
        string eventName,
        FsmClock clock,
        IReadOnlyList<ConfigRevisionEffect> effects) =>
        TransitionResult<ConfigRevisionState, ConfigRevisionEffect>.Accept(
            Name,
            fromName,
            eventName,
            next.Phase.ToString(),
            next,
            effects,
            clock,
            operationId: next.OperationId);

    private static TransitionResult<ConfigRevisionState, ConfigRevisionEffect> Reject(
        ConfigRevisionState state,
        string fromName,
        string eventName,
        FsmClock clock,
        string reason) =>
        TransitionResult<ConfigRevisionState, ConfigRevisionEffect>.Reject(
            Name,
            fromName,
            eventName,
            state,
            clock,
            operationId: state.OperationId,
            detail: reason);
}
