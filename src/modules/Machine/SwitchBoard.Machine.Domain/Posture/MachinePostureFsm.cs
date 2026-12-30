using SwitchBoard.Kernel.Fsm;
using SwitchBoard.Machine.Contracts.Posture;

namespace SwitchBoard.Machine.Domain.Posture;

public enum MachinePosturePhase
{
    Uninitialized = 1,
    Scanning = 2,
    Protected = 3,
    Exposed = 4,
    Incomplete = 5,
}

public sealed record MachinePostureState(
    MachinePosturePhase Phase,
    MachinePosturePhase? LastCompletedPhase = null,
    MachinePosture? LastPosture = null,
    DateTimeOffset? LastScanAtUtc = null,
    TimeSpan? NextScheduledScanMonotonic = null)
{
    public static MachinePostureState Initial { get; } = new(MachinePosturePhase.Uninitialized);
}

public abstract record MachinePostureEvent;

public sealed record PostureScanRequested : MachinePostureEvent;
public sealed record PostureTimerTick : MachinePostureEvent;
public sealed record PostureScanCompleted(MachinePosture Posture) : MachinePostureEvent;
public sealed record PostureScanFailed(string Reason) : MachinePostureEvent;

public abstract record MachinePostureEffect;

public sealed record RunPostureScanEffect(TimeSpan PerSourceDeadline) : MachinePostureEffect;
public sealed record WritePostureRegressionAuditEffect(
    int ExposedCount,
    IReadOnlyList<Protection>? ExposedProtections = null) : MachinePostureEffect;
public sealed record PublishPostureRegressionEventEffect(PostureRegressionDetectedEvent Event) : MachinePostureEffect;
public sealed record PublishPostureUiAlertEffect(string Message) : MachinePostureEffect;

/// <summary>
/// Pure total FSM owning periodic read-only scanning of all 18 macOS security protections.
/// </summary>
public static class MachinePostureFsm
{
    public const string Name = "MachinePostureFsm";
    public static readonly TimeSpan ScanInterval = TimeSpan.FromMinutes(15);
    public static readonly TimeSpan PerSourceDeadline = TimeSpan.FromSeconds(5);

    // SECURITY INVARIANT: INV-FSM-TOTAL
    public static TransitionResult<MachinePostureState, MachinePostureEffect> Step(
        MachinePostureState state,
        MachinePostureEvent evt,
        FsmClock clock)
    {
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(evt);

        var eventName = evt.GetType().Name;
        var fromName = state.Phase.ToString();

        return (state.Phase, evt) switch
        {
            (MachinePosturePhase.Scanning, PostureScanRequested or PostureTimerTick) => Reject(
                state,
                fromName,
                eventName,
                clock,
                "Scan already in progress."),

            (not MachinePosturePhase.Scanning, PostureScanRequested) => Accept(
                state with { Phase = MachinePosturePhase.Scanning },
                fromName,
                eventName,
                clock,
                [new RunPostureScanEffect(PerSourceDeadline)],
                "manual posture scan started"),

            // SECURITY INVARIANT: INV-FSM-MONOTONIC
            (not MachinePosturePhase.Scanning, PostureTimerTick)
                when state.NextScheduledScanMonotonic is null || clock.MonotonicNow >= state.NextScheduledScanMonotonic.Value => Accept(
                state with { Phase = MachinePosturePhase.Scanning },
                fromName,
                eventName,
                clock,
                [new RunPostureScanEffect(PerSourceDeadline)],
                "scheduled posture scan started"),

            (not MachinePosturePhase.Scanning, PostureTimerTick) => Reject(
                state,
                fromName,
                eventName,
                clock,
                "Posture scan interval has not elapsed on monotonic clock."),

            (MachinePosturePhase.Scanning, PostureScanCompleted completed) => ClassifyCompletedScan(state, completed.Posture, fromName, eventName, clock),

            (MachinePosturePhase.Scanning, PostureScanFailed) => Accept(
                state with
                {
                    Phase = MachinePosturePhase.Incomplete,
                    LastCompletedPhase = MachinePosturePhase.Incomplete,
                    LastScanAtUtc = clock.UtcNow,
                    NextScheduledScanMonotonic = clock.MonotonicNow + ScanInterval,
                },
                fromName,
                eventName,
                clock,
                [],
                "posture scan failed"),

            _ => Reject(state, fromName, eventName, clock, $"Event {eventName} is not valid in phase {fromName}."),
        };
    }

    // SECURITY INVARIANT: INV-POSTURE-CONSERVATIVE
    // Exposed always wins; NotRead or Unverified force Incomplete so unverified/missing sources never classify Protected.
    private static TransitionResult<MachinePostureState, MachinePostureEffect> ClassifyCompletedScan(
        MachinePostureState state,
        MachinePosture posture,
        string fromName,
        string eventName,
        FsmClock clock)
    {
        var exposedProtections = posture.ExposedProtections();
        var exposedCount = exposedProtections.Count;
        var notReadCount = posture.Count(ReadingStanding.NotRead);
        var unverifiedCount = posture.Count(ReadingStanding.Unverified);

        var nextPhase = exposedCount > 0
            ? MachinePosturePhase.Exposed
            : (notReadCount > 0 || unverifiedCount > 0)
                ? MachinePosturePhase.Incomplete
                : MachinePosturePhase.Protected;

        var effects = new List<MachinePostureEffect>();
        if (state.LastCompletedPhase == MachinePosturePhase.Protected && nextPhase == MachinePosturePhase.Exposed)
        {
            effects.Add(new WritePostureRegressionAuditEffect(exposedCount, exposedProtections));
            effects.Add(new PublishPostureRegressionEventEffect(
                new PostureRegressionDetectedEvent(exposedProtections, clock.UtcNow)));
            effects.Add(new PublishPostureUiAlertEffect($"macOS security posture regressed: {exposedCount} exposed protections detected."));
        }

        // SECURITY INVARIANT: INV-POSTURE-REDACTION
        // Never include administrator account names or raw member details in transition telemetry.
        var scanDetail = exposedCount > 0
            ? FormattableString.Invariant(
                $"exposed={exposedCount} ({string.Join(", ", exposedProtections)}), unverified={unverifiedCount}, notRead={notReadCount}")
            : FormattableString.Invariant(
                $"protected={posture.Count(ReadingStanding.Protected)}, unverified={unverifiedCount}, notRead={notReadCount}");

        return Accept(
            state with
            {
                Phase = nextPhase,
                LastCompletedPhase = nextPhase,
                LastPosture = posture,
                LastScanAtUtc = clock.UtcNow,
                NextScheduledScanMonotonic = clock.MonotonicNow + ScanInterval,
            },
            fromName,
            eventName,
            clock,
            effects,
            scanDetail);
    }

    private static TransitionResult<MachinePostureState, MachinePostureEffect> Accept(
        MachinePostureState next,
        string fromName,
        string eventName,
        FsmClock clock,
        IReadOnlyList<MachinePostureEffect> effects,
        string? detail = null) =>
        TransitionResult<MachinePostureState, MachinePostureEffect>.Accept(
            Name,
            fromName,
            eventName,
            next.Phase.ToString(),
            next,
            effects,
            clock,
            detail: detail);

    private static TransitionResult<MachinePostureState, MachinePostureEffect> Reject(
        MachinePostureState state,
        string fromName,
        string eventName,
        FsmClock clock,
        string reason) =>
        TransitionResult<MachinePostureState, MachinePostureEffect>.Reject(
            Name,
            fromName,
            eventName,
            state,
            clock,
            detail: reason);
}
