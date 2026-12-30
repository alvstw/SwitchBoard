using SwitchBoard.Kernel.Fsm;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;

namespace SwitchBoard.Network.Tests.Fsm;

public sealed class NetworkHealthFsmTests
{
    private static readonly FsmClock T0 = new(new DateTimeOffset(2026, 12, 12, 0, 0, 0, TimeSpan.Zero), TimeSpan.Zero);

    [Fact]
    public void CartesianStateEventMatrix_NeverThrows_AndRejectsIllegalPairsCleanly()
    {
        HealthEvent[] allEvents =
        [
            new StartNetworkMonitoring(),
            new StopNetworkMonitoring(),
            new PassiveSignalReceived(PassiveNetworkSignal.NetworkPathChanged),
            new MachineWoke(),
            new PlannedOperationStarted(OperationId: 1),
            new PlannedOperationEnded(OperationId: 1, NewEngineGeneration: 2),
            new ProbeSampled(ProbeKind.DirectPath, ProbeOutcome.Up),
            new ProbeSampled(ProbeKind.ExitProbe, ProbeOutcome.Down),
            new ProbeSampled(ProbeKind.EngineController, ProbeOutcome.Down),
        ];

        foreach (var phase in Enum.GetValues<HealthPhase>())
        {
            var state = new HealthState(
                phase,
                SettlingUntilMonotonic: null,
                new Dictionary<ProbeKind, ProbeHysteresisState>(),
                ActivePlannedOperationId: phase == HealthPhase.SuppressedForPlannedOp ? 1L : null);

            foreach (var evt in allEvents)
            {
                var result = NetworkHealthFsm.Step(state, evt, T0);
                Assert.NotNull(result);
                Assert.Equal(NetworkHealthFsm.Name, result.Record.MachineName);
                if (!result.Accepted)
                {
                    Assert.Equal(state, result.NextState);
                    Assert.Empty(result.Effects);
                }
            }
        }
    }

    [Fact]
    public void PassiveSignalsAndMachineWoke_NeverJumpToFaultStates()
    {
        var s = NetworkHealthFsm.Step(HealthState.Initial, new StartNetworkMonitoring(), T0).NextState;
        HealthEffect[] expectedRunProbes = [new RunActiveProbesEffect()];

        foreach (var signal in Enum.GetValues<PassiveNetworkSignal>())
        {
            var res = NetworkHealthFsm.Step(s, new PassiveSignalReceived(signal), T0);
            Assert.True(res.Accepted);
            Assert.Equal(HealthPhase.Probing, res.NextState.Phase);
            Assert.Equal(expectedRunProbes, res.Effects);
            Assert.Equal(s.NetworkGeneration + 1, res.NextState.NetworkGeneration);
        }

        var woke = NetworkHealthFsm.Step(s, new MachineWoke(), T0);
        Assert.True(woke.Accepted);
        Assert.Equal(HealthPhase.Probing, woke.NextState.Phase);
        Assert.Equal(TimeSpan.FromSeconds(15), woke.NextState.SettlingUntilMonotonic);
        Assert.Equal(expectedRunProbes, woke.Effects);

        // Wall-clock jump backward/forward does not prematurely end wake settling; remote failures are suppressed during 15s monotonic window.
        var wallJumpClock = new FsmClock(T0.UtcNow.AddHours(6), TimeSpan.FromSeconds(10));
        var duringSettle = woke.NextState;
        for (var i = 0; i < 4; i++)
        {
            duringSettle = NetworkHealthFsm.Step(duringSettle, new ProbeSampled(ProbeKind.ExitProbe, ProbeOutcome.Down), wallJumpClock).NextState;
        }

        Assert.Equal(HealthPhase.Probing, duringSettle.Phase);
    }

    [Fact]
    public void DirectPathBeforeRestart_BlocksExitUnhealthyUntilFreshDirectPathUpAfterFault()
    {
        var s = NetworkHealthFsm.Step(HealthState.Initial, new StartNetworkMonitoring(), T0).NextState;
        s = NetworkHealthFsm.Step(s, new ProbeSampled(ProbeKind.DirectPath, ProbeOutcome.Up), T0).NextState;
        s = NetworkHealthFsm.Step(s, new ProbeSampled(ProbeKind.EngineProcess, ProbeOutcome.Up), T0).NextState;
        Assert.Equal(HealthPhase.Healthy, s.Phase);

        // Exit starts failing WITHOUT fresh DirectPath == Up observed after fault began -> DirectPathDown (never ExitUnhealthy).
        for (var i = 0; i < 3; i++)
        {
            var clk = T0 with { MonotonicNow = TimeSpan.FromSeconds(i + 1) };
            s = NetworkHealthFsm.Step(s, new ProbeSampled(ProbeKind.ExitProbe, ProbeOutcome.Down), clk).NextState;
        }

        Assert.Equal(HealthPhase.DirectPathDown, s.Phase);

        // Now fresh DirectPath == Up arrives after fault began -> ExitUnhealthy allowed.
        var t4 = T0 with { MonotonicNow = TimeSpan.FromSeconds(4) };
        var res = NetworkHealthFsm.Step(s, new ProbeSampled(ProbeKind.DirectPath, ProbeOutcome.Up), t4);
        Assert.Equal(HealthPhase.ExitUnhealthy, res.NextState.Phase);
    }

    [Fact]
    public void AllowProbeFalse_AndAllProbesFailingSimultaneously_YieldsMonitorInconclusive()
    {
        var s = NetworkHealthFsm.Step(HealthState.Initial, new StartNetworkMonitoring(), T0).NextState;
        for (var i = 0; i < 5; i++)
        {
            s = NetworkHealthFsm.Step(s, new ProbeSampled(ProbeKind.ExitProbe, ProbeOutcome.Down, AllowProbe: false), T0).NextState;
        }

        Assert.Equal(HealthPhase.Probing, s.Phase);

        // Monitor self-fault: LinkPrimary + DirectPath + EngineProcess all fail simultaneously -> MonitorInconclusive (never EngineUnreachable).
        for (var i = 0; i < 3; i++)
        {
            var clk = T0 with { MonotonicNow = TimeSpan.FromSeconds(i * 5) };
            s = NetworkHealthFsm.Step(s, new ProbeSampled(ProbeKind.DirectPath, ProbeOutcome.Down), clk).NextState;
            s = NetworkHealthFsm.Step(s, new ProbeSampled(ProbeKind.EngineProcess, ProbeOutcome.Down), clk).NextState;
            s = NetworkHealthFsm.Step(s, new ProbeSampled(ProbeKind.LinkPrimary, ProbeOutcome.Down), clk).NextState;
        }

        Assert.Equal(HealthPhase.MonitorInconclusive, s.Phase);
    }

    [Fact]
    public void EngineProcessDownIsImmediate_WhileEngineControllerRequires10sSustainedFailure()
    {
        // EngineProcess Down transitions immediately on first failure.
        var procState = NetworkHealthFsm.Step(HealthState.Initial, new StartNetworkMonitoring(), T0).NextState;
        procState = NetworkHealthFsm.Step(procState, new ProbeSampled(ProbeKind.DirectPath, ProbeOutcome.Up), T0).NextState;
        Assert.Equal(HealthPhase.Healthy, procState.Phase);

        var procDown = NetworkHealthFsm.Step(
            procState,
            new ProbeSampled(ProbeKind.EngineProcess, ProbeOutcome.Down),
            T0 with { MonotonicNow = TimeSpan.FromSeconds(1) });
        Assert.True(procDown.Accepted);
        Assert.Equal(HealthPhase.EngineUnreachable, procDown.NextState.Phase);

        // EngineController Down requires >= 3 failures AND >= 10s sustained monotonic duration.
        var ctrlState = NetworkHealthFsm.Step(HealthState.Initial, new StartNetworkMonitoring(), T0).NextState;
        ctrlState = NetworkHealthFsm.Step(ctrlState, new ProbeSampled(ProbeKind.EngineProcess, ProbeOutcome.Up), T0).NextState;
        Assert.Equal(HealthPhase.Healthy, ctrlState.Phase);

        ctrlState = NetworkHealthFsm.Step(ctrlState, new ProbeSampled(ProbeKind.EngineController, ProbeOutcome.Down), T0 with { MonotonicNow = TimeSpan.FromSeconds(1) }).NextState;
        ctrlState = NetworkHealthFsm.Step(ctrlState, new ProbeSampled(ProbeKind.EngineController, ProbeOutcome.Down), T0 with { MonotonicNow = TimeSpan.FromSeconds(2) }).NextState;
        ctrlState = NetworkHealthFsm.Step(ctrlState, new ProbeSampled(ProbeKind.EngineController, ProbeOutcome.Down), T0 with { MonotonicNow = TimeSpan.FromSeconds(4) }).NextState;
        Assert.NotEqual(HealthPhase.EngineUnreachable, ctrlState.Phase);

        var sustained = NetworkHealthFsm.Step(ctrlState, new ProbeSampled(ProbeKind.EngineController, ProbeOutcome.Down), T0 with { MonotonicNow = TimeSpan.FromSeconds(11) });
        Assert.True(sustained.Accepted);
        Assert.Equal(HealthPhase.EngineUnreachable, sustained.NextState.Phase);
    }

    [Theory]
    [InlineData(ProbeOutcome.Down)]
    [InlineData(ProbeOutcome.Inconclusive)]
    public void TransientControllerFailures_WithLiveEngine_NeverDispatchRecovery(ProbeOutcome directPath)
    {
        var health = LiveEngineWithDirectPath(directPath);
        var recovery = ArmRecovery();

        // Two failures spanning ten seconds are insufficient. A success resets the streak,
        // then three failures spanning just under ten seconds are still insufficient.
        (int Milliseconds, ProbeOutcome Outcome)[] samples =
        [
            (3000, ProbeOutcome.Down),
            (13000, ProbeOutcome.Down),
            (14000, ProbeOutcome.Up),
            (15000, ProbeOutcome.Down),
            (20000, ProbeOutcome.Down),
            (24999, ProbeOutcome.Down),
        ];

        foreach (var (milliseconds, outcome) in samples)
        {
            var clock = T0 with { MonotonicNow = TimeSpan.FromMilliseconds(milliseconds) };
            var result = NetworkHealthFsm.Step(health, new ProbeSampled(ProbeKind.EngineController, outcome), clock);
            Assert.True(result.Accepted);
            health = result.NextState;
            Assert.NotEqual(HealthPhase.EngineUnreachable, health.Phase);
            Assert.DoesNotContain(result.Effects, static effect =>
                effect is EmitDiagnosisChangedEffect { Diagnosis: HealthPhase.EngineUnreachable });

            var decision = RecoveryFsm.Step(recovery, new RecoveryDiagnosisSettled(health.Phase), clock);
            Assert.True(decision.Accepted);
            Assert.Equal(RecoveryPhase.Armed, decision.NextState.Phase);
            Assert.Empty(decision.Effects);
            recovery = decision.NextState;
        }
    }

    [Theory]
    [InlineData(ProbeOutcome.Down)]
    [InlineData(ProbeOutcome.Inconclusive)]
    public void SustainedControllerFailure_WithLiveEngine_DispatchesLevelThreeRestart(ProbeOutcome directPath)
    {
        var health = LiveEngineWithDirectPath(directPath);
        var recovery = ArmRecovery();
        var failure = new ProbeSampled(ProbeKind.EngineController, ProbeOutcome.Down);
        foreach (var second in new[] { 3, 8 })
        {
            var sample = NetworkHealthFsm.Step(health, failure, T0 with { MonotonicNow = TimeSpan.FromSeconds(second) });
            Assert.True(sample.Accepted);
            health = sample.NextState;
            Assert.NotEqual(HealthPhase.EngineUnreachable, health.Phase);
        }

        var clock = T0 with { MonotonicNow = TimeSpan.FromSeconds(13) };
        var sustained = NetworkHealthFsm.Step(health, failure, clock);
        Assert.True(sustained.Accepted);
        Assert.Equal(HealthPhase.EngineUnreachable, sustained.NextState.Phase);
        var change = Assert.Single(sustained.Effects.OfType<EmitDiagnosisChangedEffect>());
        Assert.Equal(HealthPhase.EngineUnreachable, change.Diagnosis);

        var decision = RecoveryFsm.Step(recovery, new RecoveryDiagnosisSettled(change.Diagnosis), clock);
        Assert.True(decision.Accepted);
        Assert.Equal(RecoveryPhase.Acting, decision.NextState.Phase);
        var action = Assert.Single(decision.Effects.OfType<DispatchRecoveryActionEffect>());
        Assert.Equal(RecoveryActionKind.RestartEngine, action.ActionKind);
        Assert.Equal(3, action.EscalationLevel);
    }

    [Theory]
    [InlineData(ProbeKind.DnsResolution, 1)]
    [InlineData(ProbeKind.DnsResolution, 3)]
    [InlineData(ProbeKind.ExitProbe, 1)]
    [InlineData(ProbeKind.ExitProbe, 3)]
    public void NetworkFailure_WithResponsiveEngineAndDirectPathDown_RefusesRecovery(ProbeKind probe, int directFailures)
    {
        var health = StartWithLiveEngine();
        var recovery = ArmRecovery();
        var diagnoses = new List<HealthPhase>();
        for (var round = 0; round < 3; round++)
        {
            var clock = T0 with { MonotonicNow = TimeSpan.FromSeconds(round * 5) };
            if (round < directFailures)
            {
                SampleFailure(ProbeKind.DirectPath, clock);
            }

            SampleFailure(probe, clock);
        }

        Assert.Equal(HealthPhase.DirectPathDown, health.Phase);
        Assert.Equal(HealthPhase.DirectPathDown, Assert.Single(diagnoses));

        void SampleFailure(ProbeKind kind, FsmClock clock)
        {
            var result = NetworkHealthFsm.Step(health, new ProbeSampled(kind, ProbeOutcome.Down), clock);
            Assert.True(result.Accepted);
            health = result.NextState;
            foreach (var change in result.Effects.OfType<EmitDiagnosisChangedEffect>())
            {
                diagnoses.Add(change.Diagnosis);
                var decision = RecoveryFsm.Step(recovery, new RecoveryDiagnosisSettled(change.Diagnosis), clock);
                Assert.True(decision.Accepted);
                Assert.Equal(RecoveryPhase.Armed, decision.NextState.Phase);
                Assert.Empty(decision.Effects);
                recovery = decision.NextState;
            }
        }
    }

    private static HealthState StartWithLiveEngine()
    {
        var health = NetworkHealthFsm.Step(HealthState.Initial, new StartNetworkMonitoring(), T0).NextState;
        health = NetworkHealthFsm.Step(health, new ProbeSampled(ProbeKind.EngineProcess, ProbeOutcome.Up), T0).NextState;
        health = NetworkHealthFsm.Step(health, new ProbeSampled(ProbeKind.TunnelDevice, ProbeOutcome.Up), T0).NextState;
        health = NetworkHealthFsm.Step(health, new ProbeSampled(ProbeKind.EngineController, ProbeOutcome.Up), T0).NextState;
        Assert.Equal(HealthPhase.Healthy, health.Phase);
        return health;
    }

    private static HealthState LiveEngineWithDirectPath(ProbeOutcome directPath)
    {
        var health = StartWithLiveEngine();
        for (var second = 0; second < 3; second++)
        {
            var clock = T0 with { MonotonicNow = TimeSpan.FromSeconds(second) };
            health = NetworkHealthFsm.Step(health, new ProbeSampled(ProbeKind.DirectPath, directPath), clock).NextState;
        }

        if (directPath == ProbeOutcome.Down)
        {
            Assert.Equal(HealthPhase.DirectPathDown, health.Phase);
        }
        else
        {
            // Inconclusive samples leave the direct path unknown.
            Assert.DoesNotContain(ProbeKind.DirectPath, health.Probes.Keys);
        }

        Assert.False(health.DirectConfirmedSinceFault);
        return health;
    }

    private static RecoveryState ArmRecovery()
    {
        var armed = RecoveryFsm.Step(RecoveryState.Initial, new RecoveryModeChanged(RecoveryMode.Auto), T0);
        Assert.Equal(RecoveryPhase.Armed, armed.NextState.Phase);
        return armed.NextState;
    }

    [Fact]
    public void PlannedOperationSuppression_AndStaleNetworkGenerationSamples_AreFenced()
    {
        var s = NetworkHealthFsm.Step(HealthState.Initial, new StartNetworkMonitoring(), T0).NextState;
        s = NetworkHealthFsm.Step(s, new ProbeSampled(ProbeKind.DirectPath, ProbeOutcome.Up), T0).NextState;
        Assert.Equal(HealthPhase.Healthy, s.Phase);

        var suppressed = NetworkHealthFsm.Step(s, new PlannedOperationStarted(OperationId: 7), T0);
        Assert.True(suppressed.Accepted);
        Assert.Equal(HealthPhase.SuppressedForPlannedOp, suppressed.NextState.Phase);
        Assert.Equal(7L, suppressed.NextState.ActivePlannedOperationId);

        // Probe samples arriving during planned operation are rejected rather than diagnosing EngineUnreachable.
        Assert.False(NetworkHealthFsm.Step(suppressed.NextState, new ProbeSampled(ProbeKind.EngineProcess, ProbeOutcome.Down), T0).Accepted);

        // Mismatched PlannedOperationEnded rejected.
        Assert.False(NetworkHealthFsm.Step(suppressed.NextState, new PlannedOperationEnded(OperationId: 99, NewEngineGeneration: 2), T0).Accepted);

        // Matching PlannedOperationEnded resumes Probing with bumped NetworkGeneration and cleared probes.
        var resumed = NetworkHealthFsm.Step(suppressed.NextState, new PlannedOperationEnded(OperationId: 7, NewEngineGeneration: 2), T0);
        Assert.True(resumed.Accepted);
        Assert.Equal(HealthPhase.Probing, resumed.NextState.Phase);
        Assert.Equal(2L, resumed.NextState.EngineGeneration);
        Assert.Equal(1L, resumed.NextState.NetworkGeneration);
        Assert.Empty(resumed.NextState.Probes);
        Assert.Contains(resumed.Effects, static e => e is RunActiveProbesEffect);

        // Bump NetworkGeneration again to 2 via passive signal; stale generation 1 sample MUST be rejected.
        var gen2 = NetworkHealthFsm.Step(resumed.NextState, new PassiveSignalReceived(PassiveNetworkSignal.NetworkPathChanged), T0).NextState;
        Assert.Equal(2L, gen2.NetworkGeneration);

        var staleSample = NetworkHealthFsm.Step(
            gen2,
            new ProbeSampled(ProbeKind.EngineProcess, ProbeOutcome.Down, NetworkGeneration: 1),
            T0);
        Assert.False(staleSample.Accepted);
        Assert.Equal(gen2, staleSample.NextState);
        Assert.Empty(staleSample.Effects);

        // Current generation 2 sample accepted.
        var freshSample = NetworkHealthFsm.Step(
            gen2,
            new ProbeSampled(ProbeKind.DirectPath, ProbeOutcome.Up, NetworkGeneration: 2),
            T0);
        Assert.True(freshSample.Accepted);
        Assert.Equal(HealthPhase.Healthy, freshSample.NextState.Phase);
    }

    [Fact]
    public void TunnelDown_RequiresSustained10SecondsWhenEngineUp()
    {
        var s = NetworkHealthFsm.Step(HealthState.Initial, new StartNetworkMonitoring(), T0).NextState;
        s = NetworkHealthFsm.Step(s, new ProbeSampled(ProbeKind.EngineProcess, ProbeOutcome.Up), T0).NextState;

        // 3 failures within 4 seconds (< 10s sustained) -> does NOT trigger TunnelDown yet.
        s = NetworkHealthFsm.Step(s, new ProbeSampled(ProbeKind.TunnelDevice, ProbeOutcome.Down), T0 with { MonotonicNow = TimeSpan.FromSeconds(1) }).NextState;
        s = NetworkHealthFsm.Step(s, new ProbeSampled(ProbeKind.TunnelDevice, ProbeOutcome.Down), T0 with { MonotonicNow = TimeSpan.FromSeconds(2) }).NextState;
        s = NetworkHealthFsm.Step(s, new ProbeSampled(ProbeKind.TunnelDevice, ProbeOutcome.Down), T0 with { MonotonicNow = TimeSpan.FromSeconds(4) }).NextState;
        Assert.NotEqual(HealthPhase.TunnelDown, s.Phase);

        // Failure at >= 10s sustained -> TunnelDown.
        s = NetworkHealthFsm.Step(s, new ProbeSampled(ProbeKind.TunnelDevice, ProbeOutcome.Down), T0 with { MonotonicNow = TimeSpan.FromSeconds(11) }).NextState;
        Assert.Equal(HealthPhase.TunnelDown, s.Phase);
    }

    [Fact]
    public void OffPhase_ClearsProbesAndRejectsMonitoringEventsUntilRestarted()
    {
        var off = NetworkHealthFsm.Step(HealthState.Initial, new StopNetworkMonitoring(), T0);
        Assert.True(off.Accepted);
        Assert.Equal(HealthPhase.Off, off.NextState.Phase);
        Assert.Empty(off.Effects);
        Assert.Equal(1L, off.NextState.NetworkGeneration);

        // Off rejects probe, passive, wake, planned-op, and duplicate stop events cleanly.
        HealthEvent[] ignoredInOff =
        [
            new StopNetworkMonitoring(),
            new PassiveSignalReceived(PassiveNetworkSignal.NetworkPathChanged),
            new MachineWoke(),
            new PlannedOperationStarted(1),
            new ProbeSampled(ProbeKind.DirectPath, ProbeOutcome.Up),
        ];
        foreach (var evt in ignoredInOff)
        {
            var rejected = NetworkHealthFsm.Step(off.NextState, evt, T0);
            Assert.False(rejected.Accepted);
            Assert.Equal(off.NextState, rejected.NextState);
            Assert.Empty(rejected.Effects);
        }

        // Start from Off moves to Probing with a bumped generation, reaches Healthy, then Stop clears probes back to Off.
        var probing = NetworkHealthFsm.Step(off.NextState, new StartNetworkMonitoring(), T0);
        Assert.True(probing.Accepted);
        Assert.Equal(HealthPhase.Probing, probing.NextState.Phase);
        Assert.Equal(2L, probing.NextState.NetworkGeneration);
        Assert.Contains(probing.Effects, static e => e is RunActiveProbesEffect);

        var healthy = NetworkHealthFsm.Step(probing.NextState, new ProbeSampled(ProbeKind.DirectPath, ProbeOutcome.Up), T0).NextState;
        Assert.Equal(HealthPhase.Healthy, healthy.Phase);
        Assert.NotEmpty(healthy.Probes);

        var stopped = NetworkHealthFsm.Step(healthy, new StopNetworkMonitoring(), T0);
        Assert.True(stopped.Accepted);
        Assert.Equal(HealthPhase.Off, stopped.NextState.Phase);
        Assert.Equal(3L, stopped.NextState.NetworkGeneration);
        Assert.Empty(stopped.NextState.Probes);
        Assert.Null(stopped.NextState.SettlingUntilMonotonic);
        Assert.Null(stopped.NextState.FaultStartedMonotonic);
        Assert.Null(stopped.NextState.ActivePlannedOperationId);
        Assert.Null(stopped.NextState.DiagnosisDetail);
        Assert.False(stopped.NextState.DirectConfirmedSinceFault);
        Assert.Empty(stopped.Effects);
    }

    [Fact]
    public void AcceptedTransitionsPopulateDescriptiveDetails()
    {
        var start = NetworkHealthFsm.Step(HealthState.Initial, new StartNetworkMonitoring(), T0);
        Assert.False(string.IsNullOrWhiteSpace(start.Record.Detail));

        var up = NetworkHealthFsm.Step(start.NextState, new ProbeSampled(ProbeKind.DirectPath, ProbeOutcome.Up), T0);
        Assert.Contains("DirectPath=Up", up.Record.Detail, StringComparison.Ordinal);

        var down = NetworkHealthFsm.Step(up.NextState, new ProbeSampled(ProbeKind.EngineController, ProbeOutcome.Down), T0);
        Assert.Contains("EngineController=Down", down.Record.Detail, StringComparison.Ordinal);

        var planned = NetworkHealthFsm.Step(down.NextState, new PlannedOperationStarted(4), T0);
        Assert.Contains("4", planned.Record.Detail, StringComparison.Ordinal);

        var ended = NetworkHealthFsm.Step(planned.NextState, new PlannedOperationEnded(4, 2), T0);
        Assert.Contains("4", ended.Record.Detail, StringComparison.Ordinal);

        var passive = NetworkHealthFsm.Step(ended.NextState, new PassiveSignalReceived(PassiveNetworkSignal.DnsChanged), T0);
        Assert.Contains("DnsChanged", passive.Record.Detail, StringComparison.Ordinal);

        var woke = NetworkHealthFsm.Step(passive.NextState, new MachineWoke(), T0);
        Assert.Contains("wake settling", woke.Record.Detail, StringComparison.Ordinal);

        var stop = NetworkHealthFsm.Step(woke.NextState, new StopNetworkMonitoring(), T0);
        Assert.False(string.IsNullOrWhiteSpace(stop.Record.Detail));
    }
}
