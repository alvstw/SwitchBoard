using SwitchBoard.Kernel.Fsm;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;

namespace SwitchBoard.Network.Tests.Fsm;

public sealed class RecoveryFsmTests
{
    private static readonly FsmClock T0 = new(new DateTimeOffset(2026, 12, 12, 0, 0, 0, TimeSpan.Zero), TimeSpan.Zero);

    [Fact]
    public void CartesianStateEventMatrix_NeverThrows_AndRejectsIllegalPairsCleanly()
    {
        RecoveryEvent[] allEvents =
        [
            new RecoveryModeChanged(RecoveryMode.Off),
            new RecoveryModeChanged(RecoveryMode.Watch),
            new RecoveryModeChanged(RecoveryMode.Auto),
            new ConfigMutationLockChanged(true),
            new ConfigMutationLockChanged(false),
            new RecoveryDiagnosisSettled(HealthPhase.ExitUnhealthy),
            new RecoveryDiagnosisSettled(HealthPhase.DirectPathDown),
            new RecoveryDiagnosisSettled(HealthPhase.MonitorInconclusive),
            new RecoveryDiagnosisSettled(HealthPhase.SuppressedForPlannedOp),
            new RecoveryActionSucceeded(OperationId: 1),
            new RecoveryActionFailed("err", OperationId: 1),
            new RecoveryConfirmed(),
            new RecoveryVerifyFailed("still broken"),
            new RecoveryVerifyTimerElapsed(),
            new RecoveryCooldownElapsed(),
            new OperatorManualOverride(),
            new RecoveryCircuitResetRequested("operator"),
        ];

        foreach (var phase in Enum.GetValues<RecoveryPhase>())
        {
            var state = new RecoveryState(
                RecoveryMode.Auto,
                phase,
                EscalationLevel: 1,
                CooldownUntilMonotonic: TimeSpan.FromSeconds(10),
                CircuitTripped: phase == RecoveryPhase.CircuitOpen,
                ActionOperationId: 1);

            foreach (var evt in allEvents)
            {
                var result = RecoveryFsm.Step(state, evt, T0);
                Assert.NotNull(result);
                Assert.Equal(RecoveryFsm.Name, result.Record.MachineName);
                if (!result.Accepted)
                {
                    Assert.Equal(state, result.NextState);
                    Assert.Empty(result.Effects);
                }
            }
        }
    }

    [Fact]
    public void WatchMode_ObservesWithoutDispatchingActions_AndNonActionablePhasesNeverAct()
    {
        var watch = RecoveryFsm.Step(RecoveryState.Initial, new RecoveryModeChanged(RecoveryMode.Watch), T0).NextState;
        Assert.Equal(RecoveryPhase.Watching, watch.Phase);

        var observed = RecoveryFsm.Step(watch, new RecoveryDiagnosisSettled(HealthPhase.ExitUnhealthy), T0);
        Assert.True(observed.Accepted);
        Assert.Equal(RecoveryPhase.Watching, observed.NextState.Phase);
        Assert.Contains(observed.Effects, static e => e is RecordProposedActionEffect { EscalationLevel: 1, Fault: HealthPhase.ExitUnhealthy });
        Assert.DoesNotContain(observed.Effects, static e => e is DispatchRecoveryActionEffect);

        var armed = RecoveryFsm.Step(watch, new RecoveryModeChanged(RecoveryMode.Auto), T0).NextState;
        HealthPhase[] nonActionable =
        [
            HealthPhase.DirectPathDown,
            HealthPhase.MonitorInconclusive,
            HealthPhase.SuppressedForPlannedOp,
            HealthPhase.Healthy,
            HealthPhase.Probing,
            HealthPhase.Off,
        ];

        foreach (var diagnosis in nonActionable)
        {
            var res = RecoveryFsm.Step(armed, new RecoveryDiagnosisSettled(diagnosis), T0);
            Assert.True(res.Accepted);
            Assert.Equal(RecoveryPhase.Armed, res.NextState.Phase);
            Assert.Empty(res.Effects);
        }
    }

    [Fact]
    public void ConfigMutationLock_SuppressesDispatchWithoutTrippingCircuit()
    {
        var armed = RecoveryFsm.Step(RecoveryState.Initial, new RecoveryModeChanged(RecoveryMode.Auto), T0).NextState;
        var locked = RecoveryFsm.Step(armed, new ConfigMutationLockChanged(true), T0);
        Assert.True(locked.Accepted);
        Assert.True(locked.NextState.ConfigMutationInProgress);

        var suppressed = RecoveryFsm.Step(locked.NextState, new RecoveryDiagnosisSettled(HealthPhase.EngineUnreachable), T0);
        Assert.True(suppressed.Accepted);
        Assert.Equal(RecoveryPhase.Armed, suppressed.NextState.Phase);
        Assert.Empty(suppressed.Effects);
        Assert.Empty(suppressed.NextState.ActionTimestampsMonotonic);

        var unlocked = RecoveryFsm.Step(suppressed.NextState, new ConfigMutationLockChanged(false), T0);
        Assert.True(unlocked.Accepted);
        Assert.False(unlocked.NextState.ConfigMutationInProgress);

        var dispatched = RecoveryFsm.Step(unlocked.NextState, new RecoveryDiagnosisSettled(HealthPhase.ExitUnhealthy), T0);
        Assert.True(dispatched.Accepted);
        Assert.Equal(RecoveryPhase.Acting, dispatched.NextState.Phase);
        Assert.Contains(dispatched.Effects, static e => e is DispatchRecoveryActionEffect { ActionKind: RecoveryActionKind.SwitchExit, EscalationLevel: 1, OperationId: 1 });
    }

    [Fact]
    public void OperatorManualOverride_AcceptedFromActing_InvalidatesLateCallbacks_AndEnters120sCooldown()
    {
        var armed = RecoveryFsm.Step(RecoveryState.Initial, new RecoveryModeChanged(RecoveryMode.Auto), T0).NextState;
        var acting = RecoveryFsm.Step(armed, new RecoveryDiagnosisSettled(HealthPhase.ExitUnhealthy), T0);
        Assert.Equal(RecoveryPhase.Acting, acting.NextState.Phase);
        Assert.Equal(1L, acting.NextState.ActionOperationId);
        Assert.Contains(acting.Effects, static e => e is DispatchRecoveryActionEffect { OperationId: 1 });

        // Stale operationId rejected while Acting.
        Assert.False(RecoveryFsm.Step(acting.NextState, new RecoveryActionSucceeded(OperationId: 99), T0).Accepted);
        Assert.False(RecoveryFsm.Step(acting.NextState, new RecoveryActionFailed("stale", OperationId: 99), T0).Accepted);

        // Operator manual override preempts Acting, bumps ActionOperationId, cancels timers, enters 120s Cooldown.
        var overridden = RecoveryFsm.Step(acting.NextState, new OperatorManualOverride(), T0);
        Assert.True(overridden.Accepted);
        Assert.Equal(RecoveryPhase.Cooldown, overridden.NextState.Phase);
        Assert.Equal(2L, overridden.NextState.ActionOperationId);
        Assert.Equal(TimeSpan.FromSeconds(120), overridden.NextState.CooldownUntilMonotonic);
        Assert.Contains(overridden.Effects, static e => e is CancelRecoveryTimersEffect);
        Assert.Contains(overridden.Effects, static e => e is StartCooldownTimerEffect { Duration.TotalSeconds: 120 });

        // Late callbacks from superseded OperationId 1 rejected in Cooldown.
        Assert.False(RecoveryFsm.Step(overridden.NextState, new RecoveryActionSucceeded(OperationId: 1), T0).Accepted);
        Assert.False(RecoveryFsm.Step(overridden.NextState, new RecoveryActionFailed("late", OperationId: 1), T0).Accepted);

        // After 120s cooldown elapses and a new action starts (OperationId 3), late callback for OperationId 1 is STILL rejected.
        var t120 = T0 with { MonotonicNow = TimeSpan.FromSeconds(120) };
        var rearmed = RecoveryFsm.Step(overridden.NextState, new RecoveryCooldownElapsed(), t120).NextState;
        var acting2 = RecoveryFsm.Step(rearmed, new RecoveryDiagnosisSettled(HealthPhase.ExitUnhealthy), t120).NextState;
        Assert.Equal(3L, acting2.ActionOperationId);

        Assert.False(RecoveryFsm.Step(acting2, new RecoveryActionSucceeded(OperationId: 1), t120).Accepted);
        var validSuccess = RecoveryFsm.Step(acting2, new RecoveryActionSucceeded(OperationId: 3), t120);
        Assert.True(validSuccess.Accepted);
        Assert.Equal(RecoveryPhase.VerifyingRecovery, validSuccess.NextState.Phase);

        // OperatorManualOverride is also accepted from Armed, Cooldown, and VerifyingRecovery.
        Assert.Equal(RecoveryPhase.Cooldown, RecoveryFsm.Step(armed, new OperatorManualOverride(), T0).NextState.Phase);
        Assert.Equal(RecoveryPhase.Cooldown, RecoveryFsm.Step(overridden.NextState, new OperatorManualOverride(), T0).NextState.Phase);
        Assert.Equal(RecoveryPhase.Cooldown, RecoveryFsm.Step(validSuccess.NextState, new OperatorManualOverride(), t120).NextState.Phase);
    }

    [Fact]
    public void EscalationCircuitTripped_SurvivesModeSwitchesAndHydrate_AndRequiresExplicitReset()
    {
        var s = RecoveryFsm.Step(RecoveryState.Initial, new RecoveryModeChanged(RecoveryMode.Auto), T0).NextState;

        // Recovery 1 (t = 1m): L1 SwitchExit, succeeds, verify fails -> Cooldown (10s).
        var t1 = new FsmClock(T0.UtcNow.AddMinutes(1), TimeSpan.FromMinutes(1));
        var act1 = RecoveryFsm.Step(s, new RecoveryDiagnosisSettled(HealthPhase.ExitUnhealthy), t1);
        Assert.Equal(RecoveryPhase.Acting, act1.NextState.Phase);
        Assert.Contains(act1.Effects, static e => e is DispatchRecoveryActionEffect { ActionKind: RecoveryActionKind.SwitchExit, EscalationLevel: 1, OperationId: 1 });
        s = RecoveryFsm.Step(act1.NextState, new RecoveryActionSucceeded(act1.NextState.ActionOperationId), t1).NextState;
        s = RecoveryFsm.Step(s, new RecoveryVerifyFailed("still down"), t1).NextState;
        Assert.Equal(RecoveryPhase.Cooldown, s.Phase);

        // Cooldown must reject early monotonic elapsed even if UtcNow jumped +2 hours.
        var wallJumpEarly = new FsmClock(t1.UtcNow.AddHours(2), t1.MonotonicNow + TimeSpan.FromSeconds(5));
        Assert.False(RecoveryFsm.Step(s, new RecoveryCooldownElapsed(), wallJumpEarly).Accepted);

        var afterCd1 = new FsmClock(t1.UtcNow, t1.MonotonicNow + TimeSpan.FromSeconds(10));
        s = RecoveryFsm.Step(s, new RecoveryCooldownElapsed(), afterCd1).NextState;
        Assert.Equal(RecoveryPhase.Armed, s.Phase);

        // Recovery 2 (t = 2m): L2 ReloadEngine.
        var t2 = new FsmClock(T0.UtcNow.AddMinutes(2), TimeSpan.FromMinutes(2));
        var act2 = RecoveryFsm.Step(s, new RecoveryDiagnosisSettled(HealthPhase.ExitUnhealthy), t2);
        Assert.Contains(act2.Effects, static e => e is DispatchRecoveryActionEffect { ActionKind: RecoveryActionKind.ReloadEngine, EscalationLevel: 2, OperationId: 2 });
        s = RecoveryFsm.Step(act2.NextState, new RecoveryActionSucceeded(act2.NextState.ActionOperationId), t2).NextState;
        s = RecoveryFsm.Step(s, new RecoveryConfirmed(), t2).NextState;
        s = RecoveryFsm.Step(s, new RecoveryCooldownElapsed(), t2 with { MonotonicNow = t2.MonotonicNow + TimeSpan.FromSeconds(30) }).NextState;

        // Recovery 3 (t = 3m): succeeds and cools down.
        var t3 = new FsmClock(T0.UtcNow.AddMinutes(3), TimeSpan.FromMinutes(3));
        var act3 = RecoveryFsm.Step(s, new RecoveryDiagnosisSettled(HealthPhase.DnsBroken), t3);
        s = RecoveryFsm.Step(act3.NextState, new RecoveryActionSucceeded(act3.NextState.ActionOperationId), t3).NextState;
        s = RecoveryFsm.Step(s, new RecoveryConfirmed(), t3).NextState;
        s = RecoveryFsm.Step(s, new RecoveryCooldownElapsed(), t3 with { MonotonicNow = t3.MonotonicNow + TimeSpan.FromSeconds(30) }).NextState;

        // 4th attempt inside 15m monotonic window (even if UtcNow jumped +1 day) -> CircuitOpen with CircuitTripped == true.
        var t4WallJump = new FsmClock(T0.UtcNow.AddDays(1), TimeSpan.FromMinutes(10));
        var tripped = RecoveryFsm.Step(s, new RecoveryDiagnosisSettled(HealthPhase.ExitUnhealthy), t4WallJump);
        Assert.True(tripped.Accepted);
        Assert.Equal(RecoveryPhase.CircuitOpen, tripped.NextState.Phase);
        Assert.True(tripped.NextState.CircuitTripped);
        Assert.Contains(tripped.Effects, static e => e is PublishRecoveryCriticalAlertEffect);

        // Flipping Auto -> Watch -> Auto CANNOT bypass a tripped circuit.
        var toWatch = RecoveryFsm.Step(tripped.NextState, new RecoveryModeChanged(RecoveryMode.Watch), t4WallJump);
        Assert.True(toWatch.Accepted);
        Assert.Equal(RecoveryPhase.Watching, toWatch.NextState.Phase);
        Assert.True(toWatch.NextState.CircuitTripped);
        Assert.False(RecoveryFsm.Step(toWatch.NextState, new RecoveryModeChanged(RecoveryMode.Auto), t4WallJump).Accepted);

        // Flipping to Off also preserves CircuitTripped and blocks Auto.
        var toOff = RecoveryFsm.Step(toWatch.NextState, new RecoveryModeChanged(RecoveryMode.Off), t4WallJump);
        Assert.True(toOff.Accepted);
        Assert.Equal(RecoveryPhase.Disabled, toOff.NextState.Phase);
        Assert.True(toOff.NextState.CircuitTripped);
        Assert.False(RecoveryFsm.Step(toOff.NextState, new RecoveryModeChanged(RecoveryMode.Auto), t4WallJump).Accepted);

        // Explicit circuit reset clears CircuitTripped and timestamps from CircuitOpen and Disabled/Watching.
        var resetFromOff = RecoveryFsm.Step(toOff.NextState, new RecoveryCircuitResetRequested("operator"), t4WallJump);
        Assert.True(resetFromOff.Accepted);
        Assert.Equal(RecoveryPhase.Disabled, resetFromOff.NextState.Phase);
        Assert.False(resetFromOff.NextState.CircuitTripped);
        Assert.Equal(RecoveryPhase.Armed, RecoveryFsm.Step(resetFromOff.NextState, new RecoveryModeChanged(RecoveryMode.Auto), t4WallJump).NextState.Phase);

        var reset = RecoveryFsm.Step(tripped.NextState, new RecoveryCircuitResetRequested("operator"), t4WallJump);
        Assert.True(reset.Accepted);
        Assert.Equal(RecoveryPhase.Armed, reset.NextState.Phase);
        Assert.False(reset.NextState.CircuitTripped);
        Assert.Empty(reset.NextState.ActionTimestampsMonotonic);

        // Hydrate preserves CircuitTripped across Daemon restarts.
        var hydratedAuto = RecoveryState.Hydrate(
            RecoveryMode.Auto,
            circuitTripped: true,
            [TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(2), TimeSpan.FromMinutes(3)]);
        Assert.Equal(RecoveryPhase.CircuitOpen, hydratedAuto.Phase);
        Assert.True(hydratedAuto.CircuitTripped);
        Assert.Equal(3, hydratedAuto.ActionTimestampsMonotonic.Count);
        Assert.False(RecoveryFsm.Step(hydratedAuto, new RecoveryModeChanged(RecoveryMode.Auto), t4WallJump).Accepted);

        var hydratedWatch = RecoveryState.Hydrate(RecoveryMode.Watch, circuitTripped: true, [TimeSpan.FromMinutes(1)]);
        Assert.Equal(RecoveryPhase.Watching, hydratedWatch.Phase);
        Assert.True(hydratedWatch.CircuitTripped);
        Assert.False(RecoveryFsm.Step(hydratedWatch, new RecoveryModeChanged(RecoveryMode.Auto), t4WallJump).Accepted);

        var hydratedOff = RecoveryState.Hydrate(RecoveryMode.Off, circuitTripped: true, []);
        Assert.Equal(RecoveryPhase.Disabled, hydratedOff.Phase);
        Assert.True(hydratedOff.CircuitTripped);
        Assert.False(RecoveryFsm.Step(hydratedOff, new RecoveryModeChanged(RecoveryMode.Auto), t4WallJump).Accepted);
    }

    [Fact]
    public void AcceptedTransitionsAndAuditEffectsPopulateDescriptiveDetails()
    {
        var watch = RecoveryFsm.Step(RecoveryState.Initial, new RecoveryModeChanged(RecoveryMode.Watch), T0);
        Assert.Contains("mode=Watch", watch.Record.Detail, StringComparison.Ordinal);
        Assert.Contains(watch.Effects.OfType<RecordRecoveryAuditEffect>(), e => !string.IsNullOrWhiteSpace(e.Detail));

        var proposal = RecoveryFsm.Step(watch.NextState, new RecoveryDiagnosisSettled(HealthPhase.DnsBroken), T0);
        Assert.Contains("DnsBroken", proposal.Record.Detail, StringComparison.Ordinal);

        var auto = RecoveryFsm.Step(watch.NextState, new RecoveryModeChanged(RecoveryMode.Auto), T0);
        Assert.Contains("mode=Auto", auto.Record.Detail, StringComparison.Ordinal);

        var dispatch = RecoveryFsm.Step(auto.NextState, new RecoveryDiagnosisSettled(HealthPhase.EngineUnreachable), T0);
        Assert.Contains("RestartEngine", dispatch.Record.Detail, StringComparison.Ordinal);
        Assert.Contains(dispatch.Effects.OfType<RecordRecoveryAuditEffect>(), e => e.Detail is not null && e.Detail.Contains("EngineUnreachable", StringComparison.Ordinal));

        var acted = RecoveryFsm.Step(dispatch.NextState, new RecoveryActionSucceeded(dispatch.NextState.ActionOperationId), T0);
        Assert.Contains("verifying", acted.Record.Detail, StringComparison.Ordinal);

        var confirmed = RecoveryFsm.Step(acted.NextState, new RecoveryConfirmed(), T0);
        Assert.Contains("cooldown", confirmed.Record.Detail, StringComparison.Ordinal);
        Assert.Contains(confirmed.Effects.OfType<RecordRecoveryAuditEffect>(), e => !string.IsNullOrWhiteSpace(e.Detail));

        var failed = RecoveryFsm.Step(acted.NextState, new RecoveryVerifyFailed("probe failed"), T0);
        Assert.Contains("circuit opened", failed.Record.Detail, StringComparison.Ordinal);

        var reset = RecoveryFsm.Step(failed.NextState, new RecoveryCircuitResetRequested("uid:501"), T0);
        Assert.Contains("uid:501", reset.Record.Detail, StringComparison.Ordinal);
    }
}
