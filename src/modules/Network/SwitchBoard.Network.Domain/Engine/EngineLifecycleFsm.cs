using SwitchBoard.Kernel.Fsm;
using SwitchBoard.Network.Contracts.Configuration;

namespace SwitchBoard.Network.Domain.Engine;

public enum EnginePhase
{
    Stopped = 1,
    VerifyingBinary = 2,
    Starting = 3,
    Running = 4,
    Reloading = 5,
    Stopping = 6,
    Crashed = 7,
    Backoff = 8,
    Faulted = 9,
}

public enum EngineFaultKind
{
    None = 0,
    ConfigOrCrashFault = 1,
    BinaryIntegrityFault = 2,
}

public sealed record EngineState(
    EnginePhase Phase,
    long OperationId = 0,
    long EngineGeneration = 0,
    int? Pid = null,
    string? VerifiedBinarySha256 = null,
    EngineFaultKind FaultKind = EngineFaultKind.None,
    int RestartCountInWindow = 0,
    TimeSpan? WindowStartMonotonic = null,
    TimeSpan? CurrentBackoffDelay = null,
    string? LastFailureReason = null,
    bool RestartAfterStop = false,
    bool RequiresGuard = false)
{
    public static EngineState Initial { get; } = new(EnginePhase.Stopped);
}

public abstract record EngineEvent;

public sealed record EngineStartRequested(long OperationId, bool RequiresGuard = false, bool GuardReady = true) : EngineEvent;
public sealed record EngineBinaryVerified(long OperationId, string VerifiedBinarySha256) : EngineEvent;
public sealed record EngineBinaryVerificationFailed(long OperationId, string Reason) : EngineEvent;
public sealed record EngineProcessStarted(long EngineGeneration, int Pid) : EngineEvent;
public sealed record EngineHealthConfirmed(long EngineGeneration) : EngineEvent;
public sealed record EngineHealthTimedOut(long EngineGeneration) : EngineEvent;
public sealed record EngineProcessExited(long EngineGeneration, int ExitCode, bool GuardReady = true) : EngineEvent;
public sealed record EngineForceKillTimedOut(long EngineGeneration) : EngineEvent;
public sealed record EngineStopRequested : EngineEvent;
public sealed record EngineReloadRequested : EngineEvent;
public sealed record EngineReloadSucceeded(long EngineGeneration) : EngineEvent;
public sealed record EngineReloadFailed(long EngineGeneration, string Reason) : EngineEvent;
public sealed record EngineReloadTimedOut(long EngineGeneration) : EngineEvent;
public sealed record EngineRestartRequested : EngineEvent;
public sealed record EngineStopGraceExpired(long EngineGeneration) : EngineEvent;
public sealed record EngineBackoffTimerElapsed(long OperationId, bool GuardReady = true) : EngineEvent;
public sealed record EngineRepairStartRequested(long OperationId, long Revision, bool RequiresGuard, bool GuardReady) : EngineEvent;
public sealed record EngineResetFaultRequested : EngineEvent;

public abstract record EngineEffect;

public sealed record VerifyEngineBinarySha256Effect(long OperationId) : EngineEffect;
public sealed record SpawnEngineEffect(long OperationId, long EngineGeneration, string VerifiedBinarySha256) : EngineEffect;
public sealed record StartStartupHealthTimerEffect(long OperationId, long EngineGeneration, TimeSpan Duration) : EngineEffect;
public sealed record CancelStartupHealthTimerEffect : EngineEffect;
public sealed record NotifyEngineRunningEffect(int Pid, long EngineGeneration) : EngineEffect;
public sealed record KillEngineForceEffect(int Pid) : EngineEffect;
public sealed record StartForceKillTimerEffect(long EngineGeneration, TimeSpan Duration) : EngineEffect;
public sealed record CancelForceKillTimerEffect : EngineEffect;
public sealed record NotifyEngineFaultedEffect(string Reason, EngineFaultKind FaultKind) : EngineEffect;
public sealed record ScheduleBackoffTimerEffect(long OperationId, TimeSpan Delay) : EngineEffect;
public sealed record CancelBackoffTimerEffect : EngineEffect;
public sealed record SendSigTermEffect(int Pid) : EngineEffect;
public sealed record SendSigKillEffect(int Pid) : EngineEffect;
public sealed record StartStopGraceTimerEffect(TimeSpan Duration) : EngineEffect;
public sealed record CancelStopGraceTimerEffect : EngineEffect;
public sealed record InvokeControllerHotReloadEffect(long EngineGeneration) : EngineEffect;
public sealed record StartReloadTimerEffect(long EngineGeneration, TimeSpan Duration) : EngineEffect;
public sealed record CancelReloadTimerEffect : EngineEffect;
public sealed record NotifyEngineStoppedEffect : EngineEffect;
public sealed record RecordCrashAuditEffect(int ExitCode) : EngineEffect;
public sealed record RecordEngineAuditEffect(string Action) : EngineEffect;

/// <summary>
/// Pure total FSM owning the managed engine child process lifecycle, pre-spawn SHA-256 verification,
/// guard-readiness preconditions, validated fault repair, and bounded restart backoff.
/// </summary>
public static class EngineLifecycleFsm
{
    public const string Name = "EngineLifecycleFsm";
    public const int MaxRestartsInWindow = 5;

    public static IReadOnlyList<TimeSpan> BackoffSchedule { get; } =
    [
        TimeSpan.FromSeconds(1),
        TimeSpan.FromSeconds(2),
        TimeSpan.FromSeconds(5),
        TimeSpan.FromSeconds(10),
    ];

    public static readonly TimeSpan RestartWindow = TimeSpan.FromMinutes(5);
    public static readonly TimeSpan StartupHealthTimeout = TimeSpan.FromSeconds(10);
    public static readonly TimeSpan ReloadTimeout = TimeSpan.FromSeconds(10);
    public static readonly TimeSpan StopGracePeriod = TimeSpan.FromSeconds(5);
    public static readonly TimeSpan ForceKillTimeout = TimeSpan.FromSeconds(5);

    // SECURITY INVARIANT: INV-FSM-TOTAL & INV-ENGINE-PINNED & INV-GUARD-SELFHEAL
    // Every spawn requires observed guard readiness (when guarded), separated SHA-256 verification bound to OperationId,
    // and generation-checked lifecycle callbacks.
    public static TransitionResult<EngineState, EngineEffect> Step(
        EngineState state,
        EngineEvent evt,
        FsmClock clock)
    {
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(evt);

        var eventName = evt.GetType().Name;
        var fromName = state.Phase.ToString();

        return (state.Phase, evt) switch
        {
            (EnginePhase.Stopped, EngineStartRequested req) => HandleStartRequested(state, req, fromName, eventName, clock),

            (EnginePhase.VerifyingBinary, EngineBinaryVerified verified)
                when verified.OperationId == state.OperationId
                     && IsSha256Hex(verified.VerifiedBinarySha256) =>
                HandleBinaryVerified(state, verified, fromName, eventName, clock),

            (EnginePhase.VerifyingBinary, EngineBinaryVerificationFailed failed)
                when failed.OperationId == state.OperationId => Accept(
                state with
                {
                    Phase = EnginePhase.Faulted,
                    Pid = null,
                    FaultKind = EngineFaultKind.BinaryIntegrityFault,
                    LastFailureReason = failed.Reason,
                    RestartAfterStop = false,
                },
                fromName,
                eventName,
                clock,
                [new NotifyEngineFaultedEffect(failed.Reason, EngineFaultKind.BinaryIntegrityFault)]),

            (EnginePhase.VerifyingBinary, EngineStopRequested) => Accept(
                state with
                {
                    Phase = EnginePhase.Stopped,
                    Pid = null,
                    RestartAfterStop = false,
                },
                fromName,
                eventName,
                clock,
                [new NotifyEngineStoppedEffect()]),

            (EnginePhase.Starting, EngineProcessStarted started)
                when started.EngineGeneration == state.EngineGeneration && started.Pid > 0 => Accept(
                state with { Pid = started.Pid },
                fromName,
                eventName,
                clock,
                []),

            (EnginePhase.Starting, EngineHealthConfirmed confirmed)
                when confirmed.EngineGeneration == state.EngineGeneration && state.Pid is { } pid => Accept(
                state with
                {
                    Phase = EnginePhase.Running,
                    CurrentBackoffDelay = null,
                    FaultKind = EngineFaultKind.None,
                    LastFailureReason = null,
                },
                fromName,
                eventName,
                clock,
                [new CancelStartupHealthTimerEffect(), new NotifyEngineRunningEffect(pid, state.EngineGeneration)]),

            (EnginePhase.Starting, EngineHealthTimedOut timedOut)
                when timedOut.EngineGeneration == state.EngineGeneration =>
                HandleStartupHealthTimeout(state, fromName, eventName, clock),

            (EnginePhase.Starting, EngineProcessExited exited)
                when exited.EngineGeneration == state.EngineGeneration => HandleUnexpectedExit(
                state,
                exited.ExitCode,
                fromName,
                eventName,
                clock,
                [new CancelStartupHealthTimerEffect()]),

            (EnginePhase.Starting, EngineStopRequested) => state.Pid is { } pid
                ? Accept(
                    state with { Phase = EnginePhase.Stopping, RestartAfterStop = false },
                    fromName,
                    eventName,
                    clock,
                    [new CancelStartupHealthTimerEffect(), new SendSigTermEffect(pid), new StartStopGraceTimerEffect(StopGracePeriod)])
                : Accept(
                    state with { Phase = EnginePhase.Stopped, RestartAfterStop = false },
                    fromName,
                    eventName,
                    clock,
                    [new CancelStartupHealthTimerEffect(), new NotifyEngineStoppedEffect()]),

            (EnginePhase.Running, EngineReloadRequested) => Accept(
                state with { Phase = EnginePhase.Reloading },
                fromName,
                eventName,
                clock,
                [
                    new InvokeControllerHotReloadEffect(state.EngineGeneration),
                    new StartReloadTimerEffect(state.EngineGeneration, ReloadTimeout),
                ]),

            (EnginePhase.Running, EngineRestartRequested) when state.Pid is { } pid => Accept(
                state with { Phase = EnginePhase.Stopping, RestartAfterStop = true },
                fromName,
                eventName,
                clock,
                [new SendSigTermEffect(pid), new StartStopGraceTimerEffect(StopGracePeriod)]),

            (EnginePhase.Running, EngineStopRequested) when state.Pid is { } pid => Accept(
                state with { Phase = EnginePhase.Stopping, RestartAfterStop = false },
                fromName,
                eventName,
                clock,
                [new SendSigTermEffect(pid), new StartStopGraceTimerEffect(StopGracePeriod)]),

            (EnginePhase.Running, EngineProcessExited exited)
                when exited.EngineGeneration == state.EngineGeneration => HandleUnexpectedExit(
                state,
                exited.ExitCode,
                fromName,
                eventName,
                clock,
                [new RecordCrashAuditEffect(exited.ExitCode)]),

            (EnginePhase.Reloading, EngineReloadSucceeded succeeded)
                when succeeded.EngineGeneration == state.EngineGeneration => Accept(
                state with { Phase = EnginePhase.Running },
                fromName,
                eventName,
                clock,
                [new CancelReloadTimerEffect()]),

            (EnginePhase.Reloading, EngineReloadFailed failed)
                when failed.EngineGeneration == state.EngineGeneration && state.Pid is { } pid => Accept(
                state with { Phase = EnginePhase.Stopping, RestartAfterStop = true, LastFailureReason = failed.Reason },
                fromName,
                eventName,
                clock,
                [new CancelReloadTimerEffect(), new SendSigTermEffect(pid), new StartStopGraceTimerEffect(StopGracePeriod)]),

            (EnginePhase.Reloading, EngineReloadTimedOut timedOut)
                when timedOut.EngineGeneration == state.EngineGeneration && state.Pid is { } pid => Accept(
                state with { Phase = EnginePhase.Stopping, RestartAfterStop = true, LastFailureReason = "Hot reload timed out" },
                fromName,
                eventName,
                clock,
                [new CancelReloadTimerEffect(), new SendSigTermEffect(pid), new StartStopGraceTimerEffect(StopGracePeriod)]),

            (EnginePhase.Reloading, EngineStopRequested) when state.Pid is { } pid => Accept(
                state with { Phase = EnginePhase.Stopping, RestartAfterStop = false },
                fromName,
                eventName,
                clock,
                [new CancelReloadTimerEffect(), new SendSigTermEffect(pid), new StartStopGraceTimerEffect(StopGracePeriod)]),

            (EnginePhase.Reloading, EngineProcessExited exited)
                when exited.EngineGeneration == state.EngineGeneration => HandleUnexpectedExit(
                state,
                exited.ExitCode,
                fromName,
                eventName,
                clock,
                [new CancelReloadTimerEffect(), new RecordCrashAuditEffect(exited.ExitCode)]),

            (EnginePhase.Stopping, EngineStopGraceExpired expired)
                when expired.EngineGeneration == state.EngineGeneration && state.Pid is { } pid => Accept(
                state,
                fromName,
                eventName,
                clock,
                [new SendSigKillEffect(pid)]),

            (EnginePhase.Stopping, EngineProcessExited exited)
                when exited.EngineGeneration == state.EngineGeneration =>
                HandleStoppingExited(state, exited, fromName, eventName, clock),

            (EnginePhase.Crashed, EngineProcessExited exited)
                when exited.EngineGeneration == state.EngineGeneration => HandleUnexpectedExit(
                state,
                exited.ExitCode,
                fromName,
                eventName,
                clock,
                [new CancelForceKillTimerEffect(), new RecordCrashAuditEffect(exited.ExitCode)]),

            (EnginePhase.Crashed, EngineForceKillTimedOut timedOut)
                when timedOut.EngineGeneration == state.EngineGeneration => Accept(
                state with
                {
                    Phase = EnginePhase.Faulted,
                    FaultKind = EngineFaultKind.ConfigOrCrashFault,
                    LastFailureReason = "Engine did not exit after SIGKILL",
                    RestartAfterStop = false,
                },
                fromName,
                eventName,
                clock,
                [new NotifyEngineFaultedEffect("Engine did not exit after SIGKILL", EngineFaultKind.ConfigOrCrashFault)]),

            (EnginePhase.Crashed, EngineStopRequested) => Accept(
                state with { Phase = EnginePhase.Stopped, Pid = null, RestartAfterStop = false },
                fromName,
                eventName,
                clock,
                [new CancelForceKillTimerEffect(), new NotifyEngineStoppedEffect()]),

            (EnginePhase.Backoff, EngineBackoffTimerElapsed elapsed) =>
                HandleBackoffElapsed(state, elapsed, fromName, eventName, clock),

            (EnginePhase.Backoff, EngineStopRequested) => Accept(
                state with { Phase = EnginePhase.Stopped, Pid = null, CurrentBackoffDelay = null, RestartAfterStop = false },
                fromName,
                eventName,
                clock,
                [new CancelBackoffTimerEffect(), new NotifyEngineStoppedEffect()]),

            (EnginePhase.Faulted, EngineRepairStartRequested repair) =>
                HandleRepairStartRequested(state, repair, fromName, eventName, clock),

            (EnginePhase.Faulted, EngineResetFaultRequested) => Accept(
                state with
                {
                    Phase = EnginePhase.Stopped,
                    Pid = null,
                    FaultKind = EngineFaultKind.None,
                    RestartCountInWindow = 0,
                    WindowStartMonotonic = null,
                    CurrentBackoffDelay = null,
                    LastFailureReason = null,
                    RestartAfterStop = false,
                },
                fromName,
                eventName,
                clock,
                [new RecordEngineAuditEffect("EngineFaultReset")]),

            (EnginePhase.Faulted, EngineStopRequested) => Accept(
                state with
                {
                    Phase = EnginePhase.Stopped,
                    Pid = null,
                    FaultKind = EngineFaultKind.None,
                    CurrentBackoffDelay = null,
                    RestartAfterStop = false,
                },
                fromName,
                eventName,
                clock,
                [new NotifyEngineStoppedEffect()]),

            _ => Reject(state, fromName, eventName, clock, $"Event {eventName} is not valid in phase {fromName}."),
        };
    }

    private static TransitionResult<EngineState, EngineEffect> HandleStartRequested(
        EngineState state,
        EngineStartRequested req,
        string fromName,
        string eventName,
        FsmClock clock)
    {
        if (req.OperationId <= state.OperationId)
        {
            return Reject(state, fromName, eventName, clock, "Stale or non-monotonic operation ID.");
        }

        // SECURITY INVARIANT: INV-GUARD-SELFHEAL
        // Engine launch in guarded mode requires observed GuardTunnelActive readiness before verification/spawn.
        if (req.RequiresGuard && !req.GuardReady)
        {
            return Reject(state, fromName, eventName, clock, "Guard tunnel must be observed active before starting the engine.");
        }

        return Accept(
            state with
            {
                Phase = EnginePhase.VerifyingBinary,
                OperationId = req.OperationId,
                Pid = null,
                FaultKind = EngineFaultKind.None,
                LastFailureReason = null,
                RestartAfterStop = false,
                RequiresGuard = req.RequiresGuard,
            },
            fromName,
            eventName,
            clock,
            [new VerifyEngineBinarySha256Effect(req.OperationId)]);
    }

    private static TransitionResult<EngineState, EngineEffect> HandleBinaryVerified(
        EngineState state,
        EngineBinaryVerified verified,
        string fromName,
        string eventName,
        FsmClock clock)
    {
        var nextGen = state.EngineGeneration + 1;
        return Accept(
            state with
            {
                Phase = EnginePhase.Starting,
                EngineGeneration = nextGen,
                Pid = null,
                VerifiedBinarySha256 = verified.VerifiedBinarySha256,
            },
            fromName,
            eventName,
            clock,
            [
                new SpawnEngineEffect(verified.OperationId, nextGen, verified.VerifiedBinarySha256),
                new StartStartupHealthTimerEffect(verified.OperationId, nextGen, StartupHealthTimeout),
            ]);
    }

    private static TransitionResult<EngineState, EngineEffect> HandleStoppingExited(
        EngineState state,
        EngineProcessExited exited,
        string fromName,
        string eventName,
        FsmClock clock)
    {
        if (!state.RestartAfterStop)
        {
            return Accept(
                state with
                {
                    Phase = EnginePhase.Stopped,
                    Pid = null,
                    CurrentBackoffDelay = null,
                    RestartAfterStop = false,
                },
                fromName,
                eventName,
                clock,
                [new CancelStopGraceTimerEffect(), new NotifyEngineStoppedEffect()]);
        }

        if (state.RequiresGuard && !exited.GuardReady)
        {
            return Accept(
                state with
                {
                    Phase = EnginePhase.Stopped,
                    Pid = null,
                    CurrentBackoffDelay = null,
                    RestartAfterStop = false,
                    LastFailureReason = "Guard not ready for restart",
                },
                fromName,
                eventName,
                clock,
                [
                    new CancelStopGraceTimerEffect(),
                    new NotifyEngineFaultedEffect("Guard not ready for restart", EngineFaultKind.ConfigOrCrashFault),
                ]);
        }

        var nextOpId = state.OperationId + 1;
        return Accept(
            state with
            {
                Phase = EnginePhase.VerifyingBinary,
                OperationId = nextOpId,
                Pid = null,
                RestartAfterStop = false,
            },
            fromName,
            eventName,
            clock,
            [new CancelStopGraceTimerEffect(), new VerifyEngineBinarySha256Effect(nextOpId)]);
    }

    private static TransitionResult<EngineState, EngineEffect> HandleBackoffElapsed(
        EngineState state,
        EngineBackoffTimerElapsed elapsed,
        string fromName,
        string eventName,
        FsmClock clock)
    {
        if (elapsed.OperationId != state.OperationId)
        {
            return Reject(state, fromName, eventName, clock, "Stale backoff timer operation ID.");
        }

        if (state.RequiresGuard && !elapsed.GuardReady)
        {
            return Reject(state, fromName, eventName, clock, "Guard tunnel must be observed active before restarting after backoff.");
        }

        return Accept(
            state with
            {
                Phase = EnginePhase.VerifyingBinary,
                Pid = null,
                CurrentBackoffDelay = null,
            },
            fromName,
            eventName,
            clock,
            [new VerifyEngineBinarySha256Effect(state.OperationId)]);
    }

    private static TransitionResult<EngineState, EngineEffect> HandleRepairStartRequested(
        EngineState state,
        EngineRepairStartRequested repair,
        string fromName,
        string eventName,
        FsmClock clock)
    {
        // SECURITY INVARIANT: INV-ENGINE-PINNED
        // Binary integrity faults cannot be cleared by config-repair start; administrator binary remediation is required.
        if (state.FaultKind != EngineFaultKind.ConfigOrCrashFault)
        {
            return Reject(state, fromName, eventName, clock, "Repair start is only allowed for ConfigOrCrashFault.");
        }

        if (repair.OperationId <= state.OperationId)
        {
            return Reject(state, fromName, eventName, clock, "Stale or non-monotonic repair operation ID.");
        }

        if (repair.Revision <= 0)
        {
            return Reject(state, fromName, eventName, clock, "Repair revision must be positive.");
        }

        if (repair.RequiresGuard && !repair.GuardReady)
        {
            return Reject(state, fromName, eventName, clock, "Guard tunnel must be observed active before repair start.");
        }

        return Accept(
            state with
            {
                Phase = EnginePhase.VerifyingBinary,
                OperationId = repair.OperationId,
                Pid = null,
                FaultKind = EngineFaultKind.None,
                RestartCountInWindow = 0,
                WindowStartMonotonic = null,
                CurrentBackoffDelay = null,
                LastFailureReason = null,
                RestartAfterStop = false,
                RequiresGuard = repair.RequiresGuard,
            },
            fromName,
            eventName,
            clock,
            [
                new VerifyEngineBinarySha256Effect(repair.OperationId),
                new RecordEngineAuditEffect("EngineRepairStartRequested"),
            ]);
    }

    private static TransitionResult<EngineState, EngineEffect> HandleStartupHealthTimeout(
        EngineState state,
        string fromName,
        string eventName,
        FsmClock clock)
    {
        var effects = new List<EngineEffect> { new CancelStartupHealthTimerEffect() };
        if (state.Pid is { } pid)
        {
            effects.Add(new KillEngineForceEffect(pid));
            effects.Add(new StartForceKillTimerEffect(state.EngineGeneration, ForceKillTimeout));
            return Accept(
                state with { Phase = EnginePhase.Crashed, LastFailureReason = "Startup health check timed out" },
                fromName,
                eventName,
                clock,
                effects);
        }

        return HandleUnexpectedExit(
            state with { LastFailureReason = "Startup health check timed out" },
            exitCode: -1,
            fromName,
            eventName,
            clock,
            effects);
    }

    // SECURITY INVARIANT: INV-FSM-MONOTONIC
    // Restart budget window uses clock.MonotonicNow so wall-clock jumps never clear or prematurely exhaust the budget.
    private static TransitionResult<EngineState, EngineEffect> HandleUnexpectedExit(
        EngineState state,
        int exitCode,
        string fromName,
        string eventName,
        FsmClock clock,
        List<EngineEffect> baseEffects)
    {
        var withinWindow = state.WindowStartMonotonic is { } start
            && clock.MonotonicNow >= start
            && (clock.MonotonicNow - start) < RestartWindow;

        var nextCount = withinWindow ? state.RestartCountInWindow + 1 : 1;
        var windowStart = withinWindow ? state.WindowStartMonotonic : clock.MonotonicNow;

        if (nextCount >= MaxRestartsInWindow)
        {
            var reason = $"Restart budget exhausted after exit code {exitCode}";
            baseEffects.Add(new NotifyEngineFaultedEffect(reason, EngineFaultKind.ConfigOrCrashFault));
            return Accept(
                state with
                {
                    Phase = EnginePhase.Faulted,
                    Pid = null,
                    FaultKind = EngineFaultKind.ConfigOrCrashFault,
                    RestartCountInWindow = nextCount,
                    WindowStartMonotonic = windowStart,
                    CurrentBackoffDelay = null,
                    LastFailureReason = reason,
                    RestartAfterStop = false,
                },
                fromName,
                eventName,
                clock,
                baseEffects);
        }

        var delay = BackoffSchedule[Math.Min(nextCount - 1, BackoffSchedule.Count - 1)];
        var nextOpId = state.OperationId + 1;
        baseEffects.Add(new ScheduleBackoffTimerEffect(nextOpId, delay));

        return Accept(
            state with
            {
                Phase = EnginePhase.Backoff,
                OperationId = nextOpId,
                Pid = null,
                RestartCountInWindow = nextCount,
                WindowStartMonotonic = windowStart,
                CurrentBackoffDelay = delay,
                LastFailureReason = $"Exited with code {exitCode}",
                RestartAfterStop = false,
            },
            fromName,
            eventName,
            clock,
            baseEffects);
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

    private static TransitionResult<EngineState, EngineEffect> Accept(
        EngineState next,
        string fromName,
        string eventName,
        FsmClock clock,
        IReadOnlyList<EngineEffect> effects) =>
        TransitionResult<EngineState, EngineEffect>.Accept(
            Name,
            fromName,
            eventName,
            next.Phase.ToString(),
            next,
            effects,
            clock,
            operationId: next.OperationId,
            engineGeneration: next.EngineGeneration);

    private static TransitionResult<EngineState, EngineEffect> Reject(
        EngineState state,
        string fromName,
        string eventName,
        FsmClock clock,
        string reason) =>
        TransitionResult<EngineState, EngineEffect>.Reject(
            Name,
            fromName,
            eventName,
            state,
            clock,
            operationId: state.OperationId,
            engineGeneration: state.EngineGeneration,
            detail: reason);
}
