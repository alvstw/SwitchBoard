using SwitchBoard.Kernel.Fsm;
using SwitchBoard.Network.Contracts.Connectivity;

namespace SwitchBoard.Network.Domain.Connectivity;

public enum RecoveryPhase
{
    Disabled = 1,
    Watching = 2,
    Armed = 3,
    Cooldown = 4,
    Acting = 5,
    VerifyingRecovery = 6,
    CircuitOpen = 7,
}

public enum RecoveryActionKind
{
    SwitchExit = 1,
    ReloadEngine = 2,
    RestartEngine = 3,
}

public sealed record RecoveryState(
    RecoveryMode Mode,
    RecoveryPhase Phase,
    int EscalationLevel = 0,
    IReadOnlyList<TimeSpan>? ActionTimestampsMonotonic = null,
    TimeSpan? CooldownUntilMonotonic = null,
    RecoveryActionKind? ActiveActionKind = null,
    string? LastFault = null,
    bool CircuitTripped = false,
    bool ConfigMutationInProgress = false,
    long ActionOperationId = 0)
{
    public IReadOnlyList<TimeSpan> ActionTimestampsMonotonic { get; init; } = ActionTimestampsMonotonic ?? [];

    public static RecoveryState Initial { get; } = new(RecoveryMode.Off, RecoveryPhase.Disabled);

    // SECURITY INVARIANT: INV-FSM-MONOTONIC
    // Hydrates persisted circuit-breaker state across daemon restarts so restarts cannot clear CircuitTripped or the 3-in-15m window.
    public static RecoveryState Hydrate(
        RecoveryMode mode,
        bool circuitTripped,
        IReadOnlyList<TimeSpan> recentActionTimestampsMonotonic)
    {
        ArgumentNullException.ThrowIfNull(recentActionTimestampsMonotonic);

        var effectiveMode = Enum.IsDefined(mode) ? mode : RecoveryMode.Off;
        var phase = effectiveMode switch
        {
            RecoveryMode.Auto => circuitTripped ? RecoveryPhase.CircuitOpen : RecoveryPhase.Armed,
            RecoveryMode.Watch => RecoveryPhase.Watching,
            _ => RecoveryPhase.Disabled,
        };

        return new RecoveryState(
            effectiveMode,
            phase,
            ActionTimestampsMonotonic: [.. recentActionTimestampsMonotonic],
            CircuitTripped: circuitTripped);
    }
}

public abstract record RecoveryEvent;

public sealed record RecoveryModeChanged(RecoveryMode Mode) : RecoveryEvent;
public sealed record ConfigMutationLockChanged(bool Active) : RecoveryEvent;
public sealed record RecoveryDiagnosisSettled(HealthPhase Diagnosis) : RecoveryEvent;
public sealed record RecoveryActionSucceeded(long OperationId = 0) : RecoveryEvent;
public sealed record RecoveryActionFailed(string Reason, long OperationId = 0) : RecoveryEvent;
public sealed record RecoveryConfirmed : RecoveryEvent;
public sealed record RecoveryVerifyFailed(string Reason) : RecoveryEvent;
public sealed record RecoveryVerifyTimerElapsed : RecoveryEvent;
public sealed record RecoveryCooldownElapsed : RecoveryEvent;
public sealed record OperatorManualOverride : RecoveryEvent;
public sealed record RecoveryCircuitResetRequested(string Actor) : RecoveryEvent;

public abstract record RecoveryEffect;

public sealed record CancelRecoveryTimersEffect : RecoveryEffect;
public sealed record RecordRecoveryAuditEffect(string Action, string? Detail = null) : RecoveryEffect;
public sealed record RecordProposedActionEffect(int EscalationLevel, HealthPhase Fault) : RecoveryEffect;
public sealed record DispatchRecoveryActionEffect(RecoveryActionKind ActionKind, int EscalationLevel, long OperationId) : RecoveryEffect;
public sealed record StartVerifyRecoveryTimerEffect(TimeSpan Duration) : RecoveryEffect;
public sealed record CancelVerifyRecoveryTimerEffect : RecoveryEffect;
public sealed record TriggerActiveProbeBurstEffect : RecoveryEffect;
public sealed record StartCooldownTimerEffect(TimeSpan Duration) : RecoveryEffect;
public sealed record PublishRecoveryCriticalAlertEffect(string Message) : RecoveryEffect;

/// <summary>
/// Pure total FSM executing graduated, monotonic-rate-limited automatic recovery
/// with durable circuit-breaker latching, config-mutation lock suppression, and operation-ID callback fencing.
/// </summary>
public static class RecoveryFsm
{
    public const string Name = "RecoveryFsm";
    public const int MaxRecoveriesInWindow = 3;

    public static readonly TimeSpan CircuitWindow = TimeSpan.FromMinutes(15);
    public static readonly TimeSpan PostActionVerifyTimeout = TimeSpan.FromSeconds(20);
    public static readonly TimeSpan CooldownAfterSuccess = TimeSpan.FromSeconds(30);
    public static readonly TimeSpan CooldownAfterFailure = TimeSpan.FromSeconds(10);
    public static readonly TimeSpan ManualOverridePause = TimeSpan.FromSeconds(120);

    // SECURITY INVARIANT: INV-FSM-TOTAL
    public static TransitionResult<RecoveryState, RecoveryEffect> Step(
        RecoveryState state,
        RecoveryEvent evt,
        FsmClock clock)
    {
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(evt);

        var eventName = evt.GetType().Name;
        var fromName = state.Phase.ToString();

        if (evt is ConfigMutationLockChanged lockChanged)
        {
            return Accept(
                state with { ConfigMutationInProgress = lockChanged.Active },
                fromName,
                eventName,
                clock,
                [],
                lockChanged.Active ? "config mutation lock acquired" : "config mutation lock released");
        }

        if (evt is RecoveryModeChanged modeChanged)
        {
            return HandleModeChanged(state, modeChanged, fromName, eventName, clock);
        }

        return (state.Phase, evt) switch
        {
            (RecoveryPhase.Watching, RecoveryDiagnosisSettled settled) when IsActionableFault(settled.Diagnosis) => Accept(
                state with { LastFault = settled.Diagnosis.ToString() },
                fromName,
                eventName,
                clock,
                [new RecordProposedActionEffect(DetermineProposedLevel(state.EscalationLevel, settled.Diagnosis), settled.Diagnosis)],
                FormattableString.Invariant($"proposed L{DetermineProposedLevel(state.EscalationLevel, settled.Diagnosis)} for {settled.Diagnosis}")),

            (RecoveryPhase.Watching, RecoveryDiagnosisSettled settled) => Accept(
                state with { EscalationLevel = settled.Diagnosis == HealthPhase.Healthy ? 0 : state.EscalationLevel },
                fromName,
                eventName,
                clock,
                [],
                FormattableString.Invariant($"diagnosis {settled.Diagnosis}")),

            // SECURITY INVARIANT: INV-DIRECT-BEFORE-RESTART
            // Never triggers recovery actions for DirectPathDown, MonitorInconclusive, SuppressedForPlannedOp, or Healthy diagnoses.
            (RecoveryPhase.Armed, RecoveryDiagnosisSettled settled) when !IsActionableFault(settled.Diagnosis) => Accept(
                state with { EscalationLevel = settled.Diagnosis == HealthPhase.Healthy ? 0 : state.EscalationLevel },
                fromName,
                eventName,
                clock,
                [],
                FormattableString.Invariant($"diagnosis {settled.Diagnosis}")),

            (RecoveryPhase.Armed, RecoveryDiagnosisSettled settled) when state.ConfigMutationInProgress => Accept(
                state with { LastFault = settled.Diagnosis.ToString() },
                fromName,
                eventName,
                clock,
                [],
                FormattableString.Invariant($"deferred {settled.Diagnosis} during config mutation")),

            (RecoveryPhase.Armed, RecoveryDiagnosisSettled settled) => HandleArmedFault(state, settled.Diagnosis, fromName, eventName, clock),

            (RecoveryPhase.Acting, RecoveryActionSucceeded succeeded)
                when succeeded.OperationId < 0 || (succeeded.OperationId > 0 && succeeded.OperationId != state.ActionOperationId) =>
                Reject(state, fromName, eventName, clock, "Stale recovery action operation ID."),

            (RecoveryPhase.Acting, RecoveryActionSucceeded) => Accept(
                state with { Phase = RecoveryPhase.VerifyingRecovery },
                fromName,
                eventName,
                clock,
                [new StartVerifyRecoveryTimerEffect(PostActionVerifyTimeout), new TriggerActiveProbeBurstEffect()],
                FormattableString.Invariant($"action op {state.ActionOperationId} succeeded, verifying for {PostActionVerifyTimeout.TotalSeconds:0}s")),

            (RecoveryPhase.Acting, RecoveryActionFailed failed)
                when failed.OperationId < 0 || (failed.OperationId > 0 && failed.OperationId != state.ActionOperationId) =>
                Reject(state, fromName, eventName, clock, "Stale recovery action operation ID."),

            (RecoveryPhase.Acting, RecoveryActionFailed failed) => HandleActionOrVerifyFailure(
                state,
                failed.Reason,
                cancelVerifyTimer: false,
                fromName,
                eventName,
                clock),

            (RecoveryPhase.VerifyingRecovery, RecoveryConfirmed) => Accept(
                state with
                {
                    Phase = RecoveryPhase.Cooldown,
                    EscalationLevel = 0,
                    CooldownUntilMonotonic = clock.MonotonicNow + CooldownAfterSuccess,
                    ActiveActionKind = null,
                },
                fromName,
                eventName,
                clock,
                [
                    new CancelVerifyRecoveryTimerEffect(),
                    new StartCooldownTimerEffect(CooldownAfterSuccess),
                    new RecordRecoveryAuditEffect("RecoveryConfirmed", FormattableString.Invariant($"verified, cooldown {CooldownAfterSuccess.TotalSeconds:0}s")),
                ],
                FormattableString.Invariant($"recovery verified, cooldown {CooldownAfterSuccess.TotalSeconds:0}s")),

            (RecoveryPhase.VerifyingRecovery, RecoveryVerifyFailed failed) => HandleActionOrVerifyFailure(
                state,
                failed.Reason,
                cancelVerifyTimer: true,
                fromName,
                eventName,
                clock),

            (RecoveryPhase.VerifyingRecovery, RecoveryVerifyTimerElapsed) => HandleActionOrVerifyFailure(
                state,
                "Post-action verification timed out",
                cancelVerifyTimer: true,
                fromName,
                eventName,
                clock),

            // SECURITY INVARIANT: INV-FSM-MONOTONIC
            (RecoveryPhase.Cooldown, RecoveryCooldownElapsed)
                when state.CooldownUntilMonotonic is null || clock.MonotonicNow >= state.CooldownUntilMonotonic.Value => AcceptCooldownElapsed(
                    state,
                    fromName,
                    eventName,
                    clock),

            (RecoveryPhase.Cooldown, RecoveryCooldownElapsed) => Reject(
                state,
                fromName,
                eventName,
                clock,
                "Recovery cooldown deadline has not elapsed on monotonic clock."),

            (RecoveryPhase.Armed or RecoveryPhase.Cooldown or RecoveryPhase.Acting or RecoveryPhase.VerifyingRecovery, OperatorManualOverride) => Accept(
                state with
                {
                    Phase = RecoveryPhase.Cooldown,
                    EscalationLevel = 0,
                    CooldownUntilMonotonic = clock.MonotonicNow + ManualOverridePause,
                    ActiveActionKind = null,
                    ActionOperationId = state.Phase == RecoveryPhase.Acting
                        ? state.ActionOperationId + 1
                        : state.ActionOperationId,
                },
                fromName,
                eventName,
                clock,
                [new CancelRecoveryTimersEffect(), new StartCooldownTimerEffect(ManualOverridePause)],
                FormattableString.Invariant($"manual override pause {ManualOverridePause.TotalSeconds:0}s")),

            (_, RecoveryCircuitResetRequested reset)
                when (state.Phase == RecoveryPhase.CircuitOpen || state.CircuitTripped)
                     && !string.IsNullOrWhiteSpace(reset.Actor) => Accept(
                state with
                {
                    Phase = state.Mode switch
                    {
                        RecoveryMode.Auto => RecoveryPhase.Armed,
                        RecoveryMode.Watch => RecoveryPhase.Watching,
                        _ => RecoveryPhase.Disabled,
                    },
                    EscalationLevel = 0,
                    ActionTimestampsMonotonic = [],
                    CooldownUntilMonotonic = null,
                    ActiveActionKind = null,
                    CircuitTripped = false,
                },
                fromName,
                eventName,
                clock,
                [new RecordRecoveryAuditEffect("RecoveryCircuitReset", FormattableString.Invariant($"reset by {reset.Actor}"))],
                FormattableString.Invariant($"circuit reset by {reset.Actor}")),

            _ => Reject(state, fromName, eventName, clock, $"Event {eventName} is not valid in phase {fromName}."),
        };
    }

    private static TransitionResult<RecoveryState, RecoveryEffect> HandleModeChanged(
        RecoveryState state,
        RecoveryModeChanged modeChanged,
        string fromName,
        string eventName,
        FsmClock clock)
    {
        if (!Enum.IsDefined(modeChanged.Mode))
        {
            return Reject(state, fromName, eventName, clock, "Unsupported recovery mode.");
        }

        if (modeChanged.Mode == RecoveryMode.Off)
        {
            return Accept(
                state with
                {
                    Mode = RecoveryMode.Off,
                    Phase = RecoveryPhase.Disabled,
                    EscalationLevel = 0,
                    CooldownUntilMonotonic = null,
                    ActiveActionKind = null,
                    ActionOperationId = state.Phase == RecoveryPhase.Acting
                        ? state.ActionOperationId + 1
                        : state.ActionOperationId,
                },
                fromName,
                eventName,
                clock,
                [new CancelRecoveryTimersEffect(), new RecordRecoveryAuditEffect("RecoveryModeOff", "mode=Off, phase=Disabled")],
                "mode=Off, phase=Disabled");
        }

        if (modeChanged.Mode == RecoveryMode.Watch)
        {
            return Accept(
                state with
                {
                    Mode = RecoveryMode.Watch,
                    Phase = RecoveryPhase.Watching,
                    EscalationLevel = 0,
                    CooldownUntilMonotonic = null,
                    ActiveActionKind = null,
                    ActionOperationId = state.Phase == RecoveryPhase.Acting
                        ? state.ActionOperationId + 1
                        : state.ActionOperationId,
                },
                fromName,
                eventName,
                clock,
                [new CancelRecoveryTimersEffect(), new RecordRecoveryAuditEffect("RecoveryModeWatch", "mode=Watch, phase=Watching")],
                "mode=Watch, phase=Watching");
        }

        // SECURITY INVARIANT: INV-FSM-MONOTONIC
        // CircuitTripped is preserved across Off/Watch mode switches so Auto -> Watch -> Auto cannot bypass a tripped circuit.
        if (state.Phase == RecoveryPhase.CircuitOpen || state.CircuitTripped)
        {
            return Reject(state, fromName, eventName, clock, "Cannot enable Auto recovery while circuit breaker is open.");
        }

        var nextPhase = state.Phase is RecoveryPhase.Disabled or RecoveryPhase.Watching
            ? RecoveryPhase.Armed
            : state.Phase;

        var modeDetail = FormattableString.Invariant($"mode=Auto, phase={nextPhase}");
        return Accept(
            state with { Mode = RecoveryMode.Auto, Phase = nextPhase },
            fromName,
            eventName,
            clock,
            [new RecordRecoveryAuditEffect("RecoveryModeAuto", modeDetail)],
            modeDetail);
    }

    private static bool IsActionableFault(HealthPhase diagnosis) => diagnosis is
        HealthPhase.ExitUnhealthy
        or HealthPhase.DnsBroken
        or HealthPhase.TunnelDown
        or HealthPhase.EngineUnreachable;

    private static int DetermineProposedLevel(int currentLevel, HealthPhase fault)
    {
        var candidate = Math.Min(3, currentLevel + 1);
        return fault switch
        {
            HealthPhase.EngineUnreachable or HealthPhase.TunnelDown => 3,
            HealthPhase.DnsBroken => Math.Max(candidate, 2),
            _ => candidate,
        };
    }

    private static RecoveryActionKind ActionForLevel(int level) => level switch
    {
        1 => RecoveryActionKind.SwitchExit,
        2 => RecoveryActionKind.ReloadEngine,
        _ => RecoveryActionKind.RestartEngine,
    };

    // SECURITY INVARIANT: INV-FSM-MONOTONIC
    // Circuit breaker counts actions strictly against clock.MonotonicNow inside the 15-minute CircuitWindow.
    private static TransitionResult<RecoveryState, RecoveryEffect> HandleArmedFault(
        RecoveryState state,
        HealthPhase fault,
        string fromName,
        string eventName,
        FsmClock clock)
    {
        var recent = PruneWindow(state.ActionTimestampsMonotonic, clock.MonotonicNow);
        if (recent.Count >= MaxRecoveriesInWindow)
        {
            var circuitDetail = FormattableString.Invariant(
                $"circuit opened for {fault} ({recent.Count}/{MaxRecoveriesInWindow} in {CircuitWindow.TotalMinutes:0}m)");
            return Accept(
                state with
                {
                    Phase = RecoveryPhase.CircuitOpen,
                    ActionTimestampsMonotonic = recent,
                    ActiveActionKind = null,
                    LastFault = fault.ToString(),
                    CircuitTripped = true,
                },
                fromName,
                eventName,
                clock,
                [
                    new RecordRecoveryAuditEffect("RecoveryCircuitOpened", circuitDetail),
                    new PublishRecoveryCriticalAlertEffect("Automatic recovery circuit breaker opened after 3 recoveries in 15 minutes."),
                ],
                circuitDetail);
        }

        var nextLevel = DetermineProposedLevel(state.EscalationLevel, fault);
        var action = ActionForLevel(nextLevel);
        var nextOpId = state.ActionOperationId + 1;
        var updatedTimestamps = new List<TimeSpan>(recent) { clock.MonotonicNow };
        var dispatchDetail = FormattableString.Invariant($"{action} (L{nextLevel}) for {fault}");

        return Accept(
            state with
            {
                Phase = RecoveryPhase.Acting,
                EscalationLevel = nextLevel,
                ActionTimestampsMonotonic = updatedTimestamps,
                ActiveActionKind = action,
                LastFault = fault.ToString(),
                ActionOperationId = nextOpId,
            },
            fromName,
            eventName,
            clock,
            [
                new DispatchRecoveryActionEffect(action, nextLevel, nextOpId),
                new RecordRecoveryAuditEffect("RecoveryActionDispatched", dispatchDetail),
            ],
            FormattableString.Invariant($"dispatch {dispatchDetail}"));
    }

    private static TransitionResult<RecoveryState, RecoveryEffect> HandleActionOrVerifyFailure(
        RecoveryState state,
        string reason,
        bool cancelVerifyTimer,
        string fromName,
        string eventName,
        FsmClock clock)
    {
        var recent = PruneWindow(state.ActionTimestampsMonotonic, clock.MonotonicNow);
        var effects = new List<RecoveryEffect>();
        if (cancelVerifyTimer)
        {
            effects.Add(new CancelVerifyRecoveryTimerEffect());
        }

        if (state.EscalationLevel >= 3 || recent.Count >= MaxRecoveriesInWindow)
        {
            effects.Add(new RecordRecoveryAuditEffect("RecoveryCircuitOpened", reason));
            effects.Add(new PublishRecoveryCriticalAlertEffect($"Automatic recovery halted: {reason}"));

            return Accept(
                state with
                {
                    Phase = RecoveryPhase.CircuitOpen,
                    ActionTimestampsMonotonic = recent,
                    ActiveActionKind = null,
                    CircuitTripped = true,
                },
                fromName,
                eventName,
                clock,
                effects,
                FormattableString.Invariant($"circuit opened: {reason}"));
        }

        effects.Add(new StartCooldownTimerEffect(CooldownAfterFailure));
        effects.Add(new RecordRecoveryAuditEffect("RecoveryActionFailed", reason));

        return Accept(
            state with
            {
                Phase = RecoveryPhase.Cooldown,
                ActionTimestampsMonotonic = recent,
                CooldownUntilMonotonic = clock.MonotonicNow + CooldownAfterFailure,
                ActiveActionKind = null,
            },
            fromName,
            eventName,
            clock,
            effects,
            FormattableString.Invariant($"{reason}; cooldown {CooldownAfterFailure.TotalSeconds:0}s"));
    }

    private static List<TimeSpan> PruneWindow(IReadOnlyList<TimeSpan> timestamps, TimeSpan monotonicNow)
    {
        var kept = new List<TimeSpan>(timestamps.Count);
        foreach (var ts in timestamps)
        {
            if (monotonicNow >= ts && (monotonicNow - ts) < CircuitWindow)
            {
                kept.Add(ts);
            }
        }

        return kept;
    }

    private static TransitionResult<RecoveryState, RecoveryEffect> AcceptCooldownElapsed(
        RecoveryState state,
        string fromName,
        string eventName,
        FsmClock clock)
    {
        var nextPhase = state.Mode switch
        {
            RecoveryMode.Auto => state.CircuitTripped ? RecoveryPhase.CircuitOpen : RecoveryPhase.Armed,
            RecoveryMode.Watch => RecoveryPhase.Watching,
            _ => RecoveryPhase.Disabled,
        };

        return Accept(
            state with
            {
                Phase = nextPhase,
                CooldownUntilMonotonic = null,
            },
            fromName,
            eventName,
            clock,
            [],
            FormattableString.Invariant($"cooldown elapsed -> {nextPhase}"));
    }

    private static TransitionResult<RecoveryState, RecoveryEffect> Accept(
        RecoveryState next,
        string fromName,
        string eventName,
        FsmClock clock,
        IReadOnlyList<RecoveryEffect> effects,
        string? detail = null) =>
        TransitionResult<RecoveryState, RecoveryEffect>.Accept(
            Name,
            fromName,
            eventName,
            next.Phase.ToString(),
            next,
            effects,
            clock,
            operationId: next.ActionOperationId,
            detail: detail);

    private static TransitionResult<RecoveryState, RecoveryEffect> Reject(
        RecoveryState state,
        string fromName,
        string eventName,
        FsmClock clock,
        string reason) =>
        TransitionResult<RecoveryState, RecoveryEffect>.Reject(
            Name,
            fromName,
            eventName,
            state,
            clock,
            operationId: state.ActionOperationId,
            detail: reason);
}
