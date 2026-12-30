using SwitchBoard.Kernel.Fsm;

namespace SwitchBoard.Network.Domain.Connectivity;

public enum HealthPhase
{
    Uninitialized = 1,
    Probing = 2,
    Healthy = 3,
    MonitorInconclusive = 4,
    DirectPathDown = 5,
    TunnelDown = 6,
    EngineUnreachable = 7,
    DnsBroken = 8,
    ExitUnhealthy = 9,
    RouteLeakDetected = 10,
    SuppressedForPlannedOp = 11,
    Off = 12,
}

public enum PassiveNetworkSignal
{
    NetworkPathChanged = 1,
    DnsChanged = 2,
    DhcpChanged = 3,
}

public enum ProbeKind
{
    LinkPrimary = 1,
    DirectPath = 2,
    EngineProcess = 3,
    TunnelDevice = 4,
    DnsResolution = 5,
    ExitProbe = 6,
    RouteIntegrity = 7,
    EngineController = 8,
}

public enum ProbeOutcome
{
    Up = 1,
    Down = 2,
    Hijacked = 3,
    Inconclusive = 4,
    NotApplicable = 5,
}

public sealed record ProbeHysteresisState(
    int ConsecutiveFailures = 0,
    int ConsecutiveSuccesses = 0,
    TimeSpan? FirstFailureMonotonic = null,
    TimeSpan? LatestFailureMonotonic = null,
    TimeSpan? LastSampleMonotonic = null,
    ProbeOutcome? LastReading = null)
{
    public bool IsDropped => ConsecutiveFailures >= NetworkHealthFsm.FailuresToDrop;

    public bool IsSustained =>
        FirstFailureMonotonic is { } first
        && LatestFailureMonotonic is { } latest
        && latest >= first
        && (latest - first) >= NetworkHealthFsm.SustainedFaultDuration;
}

public sealed record HealthState(
    HealthPhase Phase,
    TimeSpan? SettlingUntilMonotonic,
    IReadOnlyDictionary<ProbeKind, ProbeHysteresisState> Probes,
    bool DirectConfirmedSinceFault = false,
    TimeSpan? FaultStartedMonotonic = null,
    string? DiagnosisDetail = null,
    long NetworkGeneration = 0,
    long? ActivePlannedOperationId = null,
    long EngineGeneration = 0)
{
    public static HealthState Initial { get; } = new(
        HealthPhase.Uninitialized,
        SettlingUntilMonotonic: null,
        new Dictionary<ProbeKind, ProbeHysteresisState>());
}

public abstract record HealthEvent;

public sealed record StartNetworkMonitoring : HealthEvent;
public sealed record StopNetworkMonitoring : HealthEvent;
public sealed record PassiveSignalReceived(PassiveNetworkSignal Signal) : HealthEvent;
public sealed record MachineWoke : HealthEvent;
public sealed record PlannedOperationStarted(long OperationId) : HealthEvent;
public sealed record PlannedOperationEnded(long OperationId, long NewEngineGeneration) : HealthEvent;
public sealed record ProbeSampled(
    ProbeKind Probe,
    ProbeOutcome Outcome,
    bool AllowProbe = true,
    long NetworkGeneration = 0) : HealthEvent;

public abstract record HealthEffect;

public sealed record RunActiveProbesEffect : HealthEffect;
public sealed record RequestDirectPathProbeEffect : HealthEffect;
public sealed record EmitDiagnosisChangedEffect(HealthPhase Diagnosis, string Detail) : HealthEffect;

/// <summary>
/// Pure total FSM diagnosing network connectivity with explicit hysteresis,
/// passive-signal containment, planned-operation suppression, generation fencing,
/// wake settling, and direct-path-before-restart invariants.
/// </summary>
public static class NetworkHealthFsm
{
    public const string Name = "NetworkHealthFsm";
    public const int FailuresToDrop = 3;
    public const int SuccessesToRise = 2;

    public static readonly TimeSpan SustainedFaultDuration = TimeSpan.FromSeconds(10);
    public static readonly TimeSpan BurstInterval = TimeSpan.FromSeconds(2);
    public static readonly TimeSpan WakeSettlingWindow = TimeSpan.FromSeconds(15);

    // SECURITY INVARIANT: INV-FSM-TOTAL
    public static TransitionResult<HealthState, HealthEffect> Step(
        HealthState state,
        HealthEvent evt,
        FsmClock clock)
    {
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(evt);

        var eventName = evt.GetType().Name;
        var fromName = state.Phase.ToString();

        return (state.Phase, evt) switch
        {
            (HealthPhase.Uninitialized, StartNetworkMonitoring) => Accept(
                state with { Phase = HealthPhase.Probing },
                fromName,
                eventName,
                clock,
                [new RunActiveProbesEffect()],
                "start network monitoring"),

            (HealthPhase.Off, StartNetworkMonitoring) => Accept(
                state with
                {
                    Phase = HealthPhase.Probing,
                    SettlingUntilMonotonic = null,
                    Probes = new Dictionary<ProbeKind, ProbeHysteresisState>(),
                    DirectConfirmedSinceFault = false,
                    FaultStartedMonotonic = null,
                    DiagnosisDetail = null,
                    NetworkGeneration = state.NetworkGeneration + 1,
                    ActivePlannedOperationId = null,
                },
                fromName,
                eventName,
                clock,
                [new RunActiveProbesEffect()],
                "restart network monitoring"),

            (not HealthPhase.Off, StopNetworkMonitoring) => Accept(
                state with
                {
                    Phase = HealthPhase.Off,
                    SettlingUntilMonotonic = null,
                    Probes = new Dictionary<ProbeKind, ProbeHysteresisState>(),
                    DirectConfirmedSinceFault = false,
                    FaultStartedMonotonic = null,
                    DiagnosisDetail = null,
                    NetworkGeneration = state.NetworkGeneration + 1,
                    ActivePlannedOperationId = null,
                },
                fromName,
                eventName,
                clock,
                [],
                "stop network monitoring"),

            (not HealthPhase.Uninitialized and not HealthPhase.Off and not HealthPhase.SuppressedForPlannedOp, PlannedOperationStarted started)
                when started.OperationId > 0 => Accept(
                state with
                {
                    Phase = HealthPhase.SuppressedForPlannedOp,
                    ActivePlannedOperationId = started.OperationId,
                    DiagnosisDetail = $"Suppressed for planned operation {started.OperationId}",
                },
                fromName,
                eventName,
                clock,
                [],
                FormattableString.Invariant($"planned operation {started.OperationId}")),

            (HealthPhase.SuppressedForPlannedOp, PlannedOperationEnded ended)
                when ended.OperationId == state.ActivePlannedOperationId
                     && ended.NewEngineGeneration >= state.EngineGeneration => Accept(
                state with
                {
                    Phase = HealthPhase.Probing,
                    ActivePlannedOperationId = null,
                    EngineGeneration = ended.NewEngineGeneration,
                    NetworkGeneration = state.NetworkGeneration + 1,
                    Probes = new Dictionary<ProbeKind, ProbeHysteresisState>(),
                    DirectConfirmedSinceFault = false,
                    FaultStartedMonotonic = null,
                    DiagnosisDetail = $"Resumed probing after planned operation {ended.OperationId}",
                },
                fromName,
                eventName,
                clock,
                [new RunActiveProbesEffect()],
                FormattableString.Invariant($"ended op {ended.OperationId}, engine gen {ended.NewEngineGeneration}")),

            (HealthPhase.SuppressedForPlannedOp, PassiveSignalReceived signal)
                when Enum.IsDefined(signal.Signal) => Accept(
                state with
                {
                    NetworkGeneration = state.NetworkGeneration + 1,
                    DirectConfirmedSinceFault = false,
                },
                fromName,
                eventName,
                clock,
                [],
                FormattableString.Invariant($"signal {signal.Signal} (suppressed, gen {state.NetworkGeneration + 1})")),

            (HealthPhase.SuppressedForPlannedOp, MachineWoke) => Accept(
                state with
                {
                    NetworkGeneration = state.NetworkGeneration + 1,
                    SettlingUntilMonotonic = clock.MonotonicNow + WakeSettlingWindow,
                    Probes = new Dictionary<ProbeKind, ProbeHysteresisState>(),
                    DirectConfirmedSinceFault = false,
                    FaultStartedMonotonic = null,
                },
                fromName,
                eventName,
                clock,
                [],
                FormattableString.Invariant($"wake settling {WakeSettlingWindow.TotalSeconds:0}s (suppressed, gen {state.NetworkGeneration + 1})")),

            // SECURITY INVARIANT: INV-PASSIVE-TRIGGER-ONLY
            // Passive network signals (NetworkPathChanged, DnsChanged, DhcpChanged) never jump to fault states;
            // they bump NetworkGeneration, clear stale direct-path confirmation, and request active probing only.
            (not HealthPhase.Uninitialized and not HealthPhase.Off and not HealthPhase.SuppressedForPlannedOp, PassiveSignalReceived signal)
                when Enum.IsDefined(signal.Signal) => Accept(
                state with
                {
                    Phase = HealthPhase.Probing,
                    NetworkGeneration = state.NetworkGeneration + 1,
                    DirectConfirmedSinceFault = false,
                    DiagnosisDetail = $"Triggered by {signal.Signal}",
                },
                fromName,
                eventName,
                clock,
                [new RunActiveProbesEffect()],
                FormattableString.Invariant($"signal {signal.Signal} (gen {state.NetworkGeneration + 1})")),

            // SECURITY INVARIANT: INV-PASSIVE-TRIGGER-ONLY & INV-FSM-MONOTONIC
            // MachineWoke bumps NetworkGeneration, clears probe streaks, and starts a 15-second monotonic settling window.
            (not HealthPhase.Uninitialized and not HealthPhase.Off and not HealthPhase.SuppressedForPlannedOp, MachineWoke) => Accept(
                state with
                {
                    Phase = HealthPhase.Probing,
                    NetworkGeneration = state.NetworkGeneration + 1,
                    SettlingUntilMonotonic = clock.MonotonicNow + WakeSettlingWindow,
                    Probes = new Dictionary<ProbeKind, ProbeHysteresisState>(),
                    DirectConfirmedSinceFault = false,
                    FaultStartedMonotonic = null,
                    DiagnosisDetail = "Settling after machine wake",
                },
                fromName,
                eventName,
                clock,
                [new RunActiveProbesEffect()],
                FormattableString.Invariant($"wake settling {WakeSettlingWindow.TotalSeconds:0}s (gen {state.NetworkGeneration + 1})")),

            (not HealthPhase.Uninitialized and not HealthPhase.Off and not HealthPhase.SuppressedForPlannedOp, ProbeSampled sample)
                when Enum.IsDefined(sample.Probe) && Enum.IsDefined(sample.Outcome) =>
                HandleProbeSample(state, sample, fromName, eventName, clock),

            _ => Reject(state, fromName, eventName, clock, $"Event {eventName} is not valid in phase {fromName}."),
        };
    }

    private static TransitionResult<HealthState, HealthEffect> HandleProbeSample(
        HealthState state,
        ProbeSampled sample,
        string fromName,
        string eventName,
        FsmClock clock)
    {
        if (sample.NetworkGeneration < 0
            || (sample.NetworkGeneration > 0 && sample.NetworkGeneration < state.NetworkGeneration))
        {
            return Reject(state, fromName, eventName, clock, "Stale network generation probe sample.");
        }

        if (sample.Probe == ProbeKind.ExitProbe && !sample.AllowProbe)
        {
            return Accept(state, fromName, eventName, clock, [], "ExitProbe skipped (probe disabled)");
        }

        if (sample.Outcome is ProbeOutcome.Inconclusive or ProbeOutcome.NotApplicable)
        {
            return Accept(state, fromName, eventName, clock, [],
                FormattableString.Invariant($"{sample.Probe}={sample.Outcome}"));
        }

        var isSettling = state.SettlingUntilMonotonic is { } until && clock.MonotonicNow < until;
        var isOnMachineProbe = sample.Probe is ProbeKind.LinkPrimary
            or ProbeKind.EngineProcess
            or ProbeKind.EngineController
            or ProbeKind.TunnelDevice
            or ProbeKind.RouteIntegrity;

        var probes = new Dictionary<ProbeKind, ProbeHysteresisState>(state.Probes);
        var current = probes.GetValueOrDefault(sample.Probe) ?? new ProbeHysteresisState();
        var directConfirmed = state.DirectConfirmedSinceFault;
        var faultStarted = state.FaultStartedMonotonic;
        string sampleDetail;

        if (sample.Outcome == ProbeOutcome.Up)
        {
            var successes = current.ConsecutiveSuccesses + 1;
            probes[sample.Probe] = current with
            {
                ConsecutiveFailures = 0,
                ConsecutiveSuccesses = successes,
                FirstFailureMonotonic = null,
                LatestFailureMonotonic = null,
                LastSampleMonotonic = clock.MonotonicNow,
                LastReading = ProbeOutcome.Up,
            };
            sampleDetail = FormattableString.Invariant($"{sample.Probe}=Up (ok {successes})");

            if (sample.Probe == ProbeKind.DirectPath)
            {
                directConfirmed = true;
            }
        }
        else
        {
            if (isSettling && !isOnMachineProbe)
            {
                return Accept(state, fromName, eventName, clock, [],
                    FormattableString.Invariant($"{sample.Probe}={sample.Outcome} (wake settling)"));
            }

            var failures = current.ConsecutiveFailures + 1;
            probes[sample.Probe] = current with
            {
                ConsecutiveFailures = failures,
                ConsecutiveSuccesses = 0,
                FirstFailureMonotonic = current.FirstFailureMonotonic ?? clock.MonotonicNow,
                LatestFailureMonotonic = clock.MonotonicNow,
                LastSampleMonotonic = clock.MonotonicNow,
                LastReading = sample.Outcome,
            };
            sampleDetail = FormattableString.Invariant($"{sample.Probe}={sample.Outcome} (fail {failures}/{FailuresToDrop})");

            if (sample.Probe == ProbeKind.DirectPath)
            {
                directConfirmed = false;
            }
            else if (faultStarted is null)
            {
                faultStarted = clock.MonotonicNow;
                directConfirmed = false;
            }
        }

        var (nextPhase, detail, extraEffects) = EvaluateDiagnosis(
            state.Phase,
            probes,
            directConfirmed,
            faultStarted);

        if (nextPhase == HealthPhase.Healthy)
        {
            faultStarted = null;
            directConfirmed = false;
        }

        var nextState = state with
        {
            Phase = nextPhase,
            SettlingUntilMonotonic = isSettling ? state.SettlingUntilMonotonic : null,
            Probes = probes,
            DirectConfirmedSinceFault = directConfirmed,
            FaultStartedMonotonic = faultStarted,
            DiagnosisDetail = detail,
        };

        var effects = new List<HealthEffect>(extraEffects);
        if (nextPhase != state.Phase && nextPhase != HealthPhase.Probing)
        {
            effects.Add(new EmitDiagnosisChangedEffect(nextPhase, detail));
        }

        var transitionDetail = nextPhase != state.Phase
            || !string.Equals(state.DiagnosisDetail, detail, StringComparison.Ordinal)
            ? FormattableString.Invariant($"{sampleDetail} · {detail}")
            : sampleDetail;
        return Accept(nextState, fromName, eventName, clock, effects, transitionDetail);
    }

    private static (HealthPhase Phase, string Detail, List<HealthEffect> Effects) EvaluateDiagnosis(
        HealthPhase currentPhase,
        IReadOnlyDictionary<ProbeKind, ProbeHysteresisState> probes,
        bool directConfirmedSinceFault,
        TimeSpan? faultStarted)
    {
        var link = probes.GetValueOrDefault(ProbeKind.LinkPrimary);
        var direct = probes.GetValueOrDefault(ProbeKind.DirectPath);
        var engineProcess = probes.GetValueOrDefault(ProbeKind.EngineProcess);
        var engineController = probes.GetValueOrDefault(ProbeKind.EngineController);
        var tunnel = probes.GetValueOrDefault(ProbeKind.TunnelDevice);
        var dns = probes.GetValueOrDefault(ProbeKind.DnsResolution);
        var exit = probes.GetValueOrDefault(ProbeKind.ExitProbe);
        var route = probes.GetValueOrDefault(ProbeKind.RouteIntegrity);

        // Monitor self-fault check: every standing probe (>= 3) including LinkPrimary failed simultaneously.
        if (link is { IsDropped: true }
            && probes.Count >= 3
            && probes.Values.All(static p => p.IsDropped))
        {
            return (HealthPhase.MonitorInconclusive, "Monitor inconclusive: all probes failed simultaneously", []);
        }

        // SECURITY INVARIANT: INV-DIRECT-BEFORE-RESTART
        // Only three local faults can justify a restart without fresh direct-path success:
        // an exited engine process (immediate), a missing tunnel device, or an unresponsive local controller.
        // The latter two require at least three consecutive failures spanning at least 10 monotonic seconds.
        if (engineProcess is { ConsecutiveFailures: >= 1, LastReading: ProbeOutcome.Down or ProbeOutcome.Hijacked })
        {
            return (HealthPhase.EngineUnreachable, "Engine process is down", []);
        }

        if (engineController is { IsDropped: true })
        {
            if (engineController.IsSustained)
            {
                return (HealthPhase.EngineUnreachable, "Engine controller unresponsive for sustained duration", []);
            }

            return (currentPhase, "Waiting for sustained engine controller fault duration", []);
        }

        if (route is { IsDropped: true })
        {
            return (HealthPhase.RouteLeakDetected, "Public route bypassed tunnel", []);
        }

        if (tunnel is { IsDropped: true })
        {
            if (tunnel.IsSustained)
            {
                return (HealthPhase.TunnelDown, "Tunnel device or routes unavailable", []);
            }

            return (currentPhase, "Waiting for sustained tunnel fault duration", []);
        }

        if (direct is { IsDropped: true })
        {
            return (HealthPhase.DirectPathDown, "Direct path outside tunnel is down", []);
        }

        // SECURITY INVARIANT: INV-DIRECT-BEFORE-RESTART
        // DnsBroken and ExitUnhealthy require fresh DirectPath == Up observed after the fault began;
        // otherwise report DirectPathDown and request a direct-path probe instead of restarting the engine.
        if (dns is { IsDropped: true })
        {
            if (directConfirmedSinceFault && direct?.LastReading == ProbeOutcome.Up)
            {
                return (HealthPhase.DnsBroken, "DNS resolution through tunnel failed while direct path is up", []);
            }

            return (HealthPhase.DirectPathDown, "Direct path unconfirmed since DNS fault began", [new RequestDirectPathProbeEffect()]);
        }

        if (exit is { IsDropped: true })
        {
            if (directConfirmedSinceFault && direct?.LastReading == ProbeOutcome.Up)
            {
                return (HealthPhase.ExitUnhealthy, "Active exit unhealthy while direct path is up", []);
            }

            return (HealthPhase.DirectPathDown, "Direct path unconfirmed since exit fault began", [new RequestDirectPathProbeEffect()]);
        }

        if (link is { IsDropped: true })
        {
            return (HealthPhase.DirectPathDown, "Primary link probe failing", []);
        }

        var wasFaulted = currentPhase is not (HealthPhase.Uninitialized
            or HealthPhase.Off
            or HealthPhase.Probing
            or HealthPhase.Healthy
            or HealthPhase.SuppressedForPlannedOp);
        var requiredSuccesses = wasFaulted ? SuccessesToRise : 1;

        var anyFailing = probes.Values.Any(static p => p.ConsecutiveFailures > 0);
        var hasStandingSuccess = probes.Count > 0 && !anyFailing
            && probes.Values.All(p => p.ConsecutiveSuccesses >= requiredSuccesses);

        if (hasStandingSuccess && faultStarted is null)
        {
            return (HealthPhase.Healthy, "All standing probes healthy", []);
        }

        if (hasStandingSuccess && !anyFailing)
        {
            return (HealthPhase.Healthy, "Probes recovered", []);
        }

        return (currentPhase, "Probing network paths", []);
    }

    private static TransitionResult<HealthState, HealthEffect> Accept(
        HealthState next,
        string fromName,
        string eventName,
        FsmClock clock,
        IReadOnlyList<HealthEffect> effects,
        string? detail = null) =>
        TransitionResult<HealthState, HealthEffect>.Accept(
            Name,
            fromName,
            eventName,
            next.Phase.ToString(),
            next,
            effects,
            clock,
            operationId: next.ActivePlannedOperationId ?? 0,
            engineGeneration: next.EngineGeneration,
            detail: detail);

    private static TransitionResult<HealthState, HealthEffect> Reject(
        HealthState state,
        string fromName,
        string eventName,
        FsmClock clock,
        string reason) =>
        TransitionResult<HealthState, HealthEffect>.Reject(
            Name,
            fromName,
            eventName,
            state,
            clock,
            operationId: state.ActivePlannedOperationId ?? 0,
            engineGeneration: state.EngineGeneration,
            detail: reason);
}
