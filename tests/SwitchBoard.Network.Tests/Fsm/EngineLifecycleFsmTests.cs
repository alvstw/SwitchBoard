using SwitchBoard.Kernel.Fsm;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Mihomo;

namespace SwitchBoard.Network.Tests.Fsm;

public sealed class EngineLifecycleFsmTests
{
    private static readonly FsmClock T0 = new(new DateTimeOffset(2026, 12, 12, 0, 0, 0, TimeSpan.Zero), TimeSpan.Zero);

    [Fact]
    public void CartesianStateEventMatrix_NeverThrows_AndRejectsIllegalPairsCleanly()
    {
        EngineEvent[] allEvents =
        [
            new EngineStartRequested(OperationId: 2, RequiresGuard: true, GuardReady: true),
            new EngineBinaryVerified(OperationId: 1, VerifiedBinarySha256: MihomoReleaseCatalog.Arm64ArchiveSha256Hex),
            new EngineBinaryVerificationFailed(OperationId: 1, Reason: "hash mismatch"),
            new EngineProcessStarted(EngineGeneration: 1, Pid: 42),
            new EngineHealthConfirmed(EngineGeneration: 1),
            new EngineHealthTimedOut(EngineGeneration: 1),
            new EngineProcessExited(EngineGeneration: 1, ExitCode: 1, GuardReady: true),
            new EngineForceKillTimedOut(EngineGeneration: 1),
            new EngineStopRequested(),
            new EngineReloadRequested(),
            new EngineReloadSucceeded(EngineGeneration: 1),
            new EngineReloadFailed(EngineGeneration: 1, Reason: "reload err"),
            new EngineReloadTimedOut(EngineGeneration: 1),
            new EngineRestartRequested(),
            new EngineStopGraceExpired(EngineGeneration: 1),
            new EngineBackoffTimerElapsed(OperationId: 1, GuardReady: true),
            new EngineRepairStartRequested(OperationId: 2, Revision: 3, RequiresGuard: true, GuardReady: true),
            new EngineResetFaultRequested(),
        ];

        foreach (var phase in Enum.GetValues<EnginePhase>())
        {
            var state = new EngineState(
                phase,
                OperationId: 1,
                EngineGeneration: 1,
                Pid: 101,
                FaultKind: phase == EnginePhase.Faulted ? EngineFaultKind.ConfigOrCrashFault : EngineFaultKind.None,
                RestartAfterStop: false);

            foreach (var evt in allEvents)
            {
                var result = EngineLifecycleFsm.Step(state, evt, T0);
                Assert.NotNull(result);
                Assert.Equal(EngineLifecycleFsm.Name, result.Record.MachineName);
                if (!result.Accepted)
                {
                    Assert.Equal(state, result.NextState);
                    Assert.Empty(result.Effects);
                    Assert.False(string.IsNullOrWhiteSpace(result.Record.Detail));
                }
            }
        }
    }

    [Fact]
    public void GuardReadinessGate_BlocksStartUntilGuardReady_ThenVerifiesBinaryBeforeSpawnAndChecksGenerations()
    {
        var s0 = EngineState.Initial;

        // Guard required but not ready -> blocked cleanly in Stopped.
        var blocked = EngineLifecycleFsm.Step(s0, new EngineStartRequested(OperationId: 1, RequiresGuard: true, GuardReady: false), T0);
        Assert.False(blocked.Accepted);
        Assert.Equal(EnginePhase.Stopped, blocked.NextState.Phase);
        Assert.Empty(blocked.Effects);

        // Guard ready -> VerifyingBinary (no SpawnEngineEffect yet).
        var verifying = EngineLifecycleFsm.Step(s0, new EngineStartRequested(OperationId: 1, RequiresGuard: true, GuardReady: true), T0);
        Assert.True(verifying.Accepted);
        Assert.Equal(EnginePhase.VerifyingBinary, verifying.NextState.Phase);
        Assert.Contains(verifying.Effects, static e => e is VerifyEngineBinarySha256Effect { OperationId: 1 });
        Assert.DoesNotContain(verifying.Effects, static e => e is SpawnEngineEffect);

        // Stale OperationId and invalid non-hex digest rejected.
        Assert.False(EngineLifecycleFsm.Step(
            verifying.NextState,
            new EngineBinaryVerified(OperationId: 99, MihomoReleaseCatalog.Arm64ArchiveSha256Hex),
            T0).Accepted);
        Assert.False(EngineLifecycleFsm.Step(
            verifying.NextState,
            new EngineBinaryVerified(OperationId: 1, MihomoReleaseCatalog.Arm64ArchiveSha256Hex.ToUpperInvariant()),
            T0).Accepted);

        // Verified -> Starting with incremented EngineGeneration.
        var starting = EngineLifecycleFsm.Step(
            verifying.NextState,
            new EngineBinaryVerified(OperationId: 1, MihomoReleaseCatalog.Arm64ArchiveSha256Hex),
            T0);
        Assert.True(starting.Accepted);
        Assert.Equal(EnginePhase.Starting, starting.NextState.Phase);
        Assert.Equal(1L, starting.NextState.EngineGeneration);
        Assert.Contains(starting.Effects, static e => e is SpawnEngineEffect { OperationId: 1, EngineGeneration: 1 });
        Assert.Contains(starting.Effects, static e => e is StartStartupHealthTimerEffect { OperationId: 1, EngineGeneration: 1 });

        // Stale EngineGeneration callbacks rejected.
        Assert.False(EngineLifecycleFsm.Step(starting.NextState, new EngineProcessStarted(EngineGeneration: 99, Pid: 42), T0).Accepted);
        var started = EngineLifecycleFsm.Step(starting.NextState, new EngineProcessStarted(EngineGeneration: 1, Pid: 42), T0);
        Assert.True(started.Accepted);
        Assert.Equal(42, started.NextState.Pid);

        Assert.False(EngineLifecycleFsm.Step(started.NextState, new EngineHealthConfirmed(EngineGeneration: 99), T0).Accepted);
        var running = EngineLifecycleFsm.Step(started.NextState, new EngineHealthConfirmed(EngineGeneration: 1), T0);
        Assert.True(running.Accepted);
        Assert.Equal(EnginePhase.Running, running.NextState.Phase);
        Assert.Contains(running.Effects, static e => e is NotifyEngineRunningEffect { Pid: 42, EngineGeneration: 1 });
    }

    [Fact]
    public void BinaryIntegrityFault_BlocksRepairStart_WhileConfigOrCrashFaultAllowsRepairStart()
    {
        var verifying = EngineLifecycleFsm.Step(
            EngineState.Initial,
            new EngineStartRequested(OperationId: 1, RequiresGuard: true, GuardReady: true),
            T0).NextState;

        var binaryFault = EngineLifecycleFsm.Step(
            verifying,
            new EngineBinaryVerificationFailed(OperationId: 1, Reason: "sha mismatch"),
            T0);

        Assert.True(binaryFault.Accepted);
        Assert.Equal(EnginePhase.Faulted, binaryFault.NextState.Phase);
        Assert.Equal(EngineFaultKind.BinaryIntegrityFault, binaryFault.NextState.FaultKind);
        Assert.Contains(binaryFault.Effects, static e => e is NotifyEngineFaultedEffect { FaultKind: EngineFaultKind.BinaryIntegrityFault });
        Assert.DoesNotContain(binaryFault.Effects, static e => e is SpawnEngineEffect);

        // BinaryIntegrityFault MUST reject config-repair start.
        var repairDenied = EngineLifecycleFsm.Step(
            binaryFault.NextState,
            new EngineRepairStartRequested(OperationId: 2, Revision: 2, RequiresGuard: true, GuardReady: true),
            T0);
        Assert.False(repairDenied.Accepted);

        // Explicit fault reset clears Faulted -> Stopped with audit record.
        var reset = EngineLifecycleFsm.Step(binaryFault.NextState, new EngineResetFaultRequested(), T0);
        Assert.True(reset.Accepted);
        Assert.Equal(EnginePhase.Stopped, reset.NextState.Phase);
        Assert.Equal(EngineFaultKind.None, reset.NextState.FaultKind);
        Assert.Contains(reset.Effects, static e => e is RecordEngineAuditEffect { Action: "EngineFaultReset" });

        // ConfigOrCrashFault MUST allow repair start when guard is ready and operationId is monotonic.
        var crashFault = new EngineState(
            EnginePhase.Faulted,
            OperationId: 5,
            EngineGeneration: 3,
            FaultKind: EngineFaultKind.ConfigOrCrashFault,
            RestartCountInWindow: 5,
            RequiresGuard: true);

        Assert.False(EngineLifecycleFsm.Step(
            crashFault,
            new EngineRepairStartRequested(OperationId: 6, Revision: 4, RequiresGuard: true, GuardReady: false),
            T0).Accepted);

        Assert.False(EngineLifecycleFsm.Step(
            crashFault,
            new EngineRepairStartRequested(OperationId: 5, Revision: 4, RequiresGuard: true, GuardReady: true),
            T0).Accepted);

        var repaired = EngineLifecycleFsm.Step(
            crashFault,
            new EngineRepairStartRequested(OperationId: 6, Revision: 4, RequiresGuard: true, GuardReady: true),
            T0);

        Assert.True(repaired.Accepted);
        Assert.Equal(EnginePhase.VerifyingBinary, repaired.NextState.Phase);
        Assert.Equal(0, repaired.NextState.RestartCountInWindow);
        Assert.Equal(EngineFaultKind.None, repaired.NextState.FaultKind);
        Assert.Contains(repaired.Effects, static e => e is VerifyEngineBinarySha256Effect { OperationId: 6 });
        Assert.Contains(repaired.Effects, static e => e is RecordEngineAuditEffect { Action: "EngineRepairStartRequested" });
    }

    [Fact]
    public void Reloading_AcceptsStopRequested_AndReloadFailureEscalatesThroughVerifyingBinary()
    {
        var running = new EngineState(
            EnginePhase.Running,
            OperationId: 1,
            EngineGeneration: 1,
            Pid: 900,
            RequiresGuard: true);

        var reloading = EngineLifecycleFsm.Step(running, new EngineReloadRequested(), T0);
        Assert.Equal(EnginePhase.Reloading, reloading.NextState.Phase);
        Assert.Contains(reloading.Effects, static e => e is InvokeControllerHotReloadEffect { EngineGeneration: 1 });

        // Reloading + EngineStopRequested stops cleanly without restart.
        var stopFromReload = EngineLifecycleFsm.Step(reloading.NextState, new EngineStopRequested(), T0);
        Assert.True(stopFromReload.Accepted);
        Assert.Equal(EnginePhase.Stopping, stopFromReload.NextState.Phase);
        Assert.False(stopFromReload.NextState.RestartAfterStop);
        Assert.Contains(stopFromReload.Effects, static e => e is CancelReloadTimerEffect);
        Assert.Contains(stopFromReload.Effects, static e => e is SendSigTermEffect { Pid: 900 });

        // Reloading + EngineReloadFailed escalates to guarded restart via VerifyingBinary.
        var failed = EngineLifecycleFsm.Step(reloading.NextState, new EngineReloadFailed(EngineGeneration: 1, Reason: "rejected"), T0);
        Assert.True(failed.Accepted);
        Assert.Equal(EnginePhase.Stopping, failed.NextState.Phase);
        Assert.True(failed.NextState.RestartAfterStop);
        Assert.Contains(failed.Effects, static e => e is SendSigTermEffect { Pid: 900 });

        // If guard is not ready on exit, refuse restart and fault instead of spawning.
        var noGuardExit = EngineLifecycleFsm.Step(failed.NextState, new EngineProcessExited(EngineGeneration: 1, ExitCode: 0, GuardReady: false), T0);
        Assert.True(noGuardExit.Accepted);
        Assert.Equal(EnginePhase.Stopped, noGuardExit.NextState.Phase);
        Assert.Contains(noGuardExit.Effects, static e => e is NotifyEngineFaultedEffect);

        // When guard is ready, restart goes through VerifyingBinary before spawning.
        var exited = EngineLifecycleFsm.Step(failed.NextState, new EngineProcessExited(EngineGeneration: 1, ExitCode: 0, GuardReady: true), T0);
        Assert.True(exited.Accepted);
        Assert.Equal(EnginePhase.VerifyingBinary, exited.NextState.Phase);
        Assert.Contains(exited.Effects, static e => e is VerifyEngineBinarySha256Effect { OperationId: 2 });
        Assert.DoesNotContain(exited.Effects, static e => e is SpawnEngineEffect);
    }

    [Fact]
    public void Crashed_ForceKillTimedOut_TransitionsToFaulted()
    {
        var starting = new EngineState(
            EnginePhase.Starting,
            OperationId: 1,
            EngineGeneration: 1,
            Pid: 777);

        var crashed = EngineLifecycleFsm.Step(starting, new EngineHealthTimedOut(EngineGeneration: 1), T0);
        Assert.True(crashed.Accepted);
        Assert.Equal(EnginePhase.Crashed, crashed.NextState.Phase);
        Assert.Contains(crashed.Effects, static e => e is KillEngineForceEffect { Pid: 777 });
        Assert.Contains(crashed.Effects, static e => e is StartForceKillTimerEffect { EngineGeneration: 1 });

        Assert.False(EngineLifecycleFsm.Step(crashed.NextState, new EngineForceKillTimedOut(EngineGeneration: 99), T0).Accepted);

        var faulted = EngineLifecycleFsm.Step(crashed.NextState, new EngineForceKillTimedOut(EngineGeneration: 1), T0);
        Assert.True(faulted.Accepted);
        Assert.Equal(EnginePhase.Faulted, faulted.NextState.Phase);
        Assert.Equal(EngineFaultKind.ConfigOrCrashFault, faulted.NextState.FaultKind);
        Assert.Contains(faulted.Effects, static e => e is NotifyEngineFaultedEffect { FaultKind: EngineFaultKind.ConfigOrCrashFault });
    }

    [Fact]
    public void CrashLoop_AppliesBackoffScheduleAndMonotonic5MinuteBudget()
    {
        TimeSpan[] expectedDelays =
        [
            TimeSpan.FromSeconds(1),
            TimeSpan.FromSeconds(2),
            TimeSpan.FromSeconds(5),
            TimeSpan.FromSeconds(10),
        ];

        // Exact 5 crashes inside 5-minute monotonic window -> Faulted on 5th crash despite wild UtcNow jumps.
        var s = EngineState.Initial;
        for (var i = 0; i < 5; i++)
        {
            var mono = TimeSpan.FromSeconds(i * 30);
            var utc = T0.UtcNow.AddHours(i == 2 ? 10 : -5);
            var clk = new FsmClock(utc, mono);

            s = EngineLifecycleFsm.Step(s, new EngineStartRequested(s.OperationId + 1), clk).NextState;
            s = EngineLifecycleFsm.Step(s, new EngineBinaryVerified(s.OperationId, MihomoReleaseCatalog.Arm64ArchiveSha256Hex), clk).NextState;
            s = EngineLifecycleFsm.Step(s, new EngineProcessStarted(s.EngineGeneration, 200 + i), clk).NextState;
            s = EngineLifecycleFsm.Step(s, new EngineHealthConfirmed(s.EngineGeneration), clk).NextState;
            var crash = EngineLifecycleFsm.Step(s, new EngineProcessExited(s.EngineGeneration, 1), clk);
            Assert.True(crash.Accepted);
            s = crash.NextState;

            if (i < 4)
            {
                Assert.Equal(EnginePhase.Backoff, s.Phase);
                Assert.Equal(expectedDelays[i], s.CurrentBackoffDelay);

                // Stale backoff operationId rejected.
                Assert.False(EngineLifecycleFsm.Step(s, new EngineBackoffTimerElapsed(s.OperationId + 99), clk).Accepted);

                s = EngineLifecycleFsm.Step(s, new EngineBackoffTimerElapsed(s.OperationId), clk).NextState;
                Assert.Equal(EnginePhase.VerifyingBinary, s.Phase);
                s = EngineLifecycleFsm.Step(s, new EngineStopRequested(), clk).NextState;
                Assert.Equal(EnginePhase.Stopped, s.Phase);
            }
            else
            {
                Assert.Equal(EnginePhase.Faulted, s.Phase);
                Assert.Equal(EngineFaultKind.ConfigOrCrashFault, s.FaultKind);
            }
        }
    }
}
