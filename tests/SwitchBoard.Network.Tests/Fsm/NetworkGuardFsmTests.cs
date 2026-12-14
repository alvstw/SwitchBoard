using SwitchBoard.Kernel.Fsm;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Domain.Engine;

namespace SwitchBoard.Network.Tests.Fsm;

public sealed class NetworkGuardFsmTests
{
    private static readonly FsmClock T0 = new(new DateTimeOffset(2026, 12, 12, 0, 0, 0, TimeSpan.Zero), TimeSpan.Zero);

    [Fact]
    public void CartesianStateEventMatrix_NeverThrows_AndRejectsIllegalPairsCleanly()
    {
        GuardEvent[] allEvents =
        [
            new ConfigureGuard(GuardMode.GuardTunnel, GuardFaultPolicy.HoldUntilUnseal, TimeSpan.FromSeconds(30), true),
            new ActivateGuard(OperationId: 2, BlockIpv6: true, DnsTarget: "198.18.0.2"),
            new GuardTunnelOpened(OperationId: 1, InterfaceName: "utun9"),
            new SessionDnsRegistered(OperationId: 1, SessionDnsKey: "State:/Network/Service/sb/DNS"),
            new GuardActivationFailed(OperationId: 1, Reason: "utun err"),
            new GuardPacketsDropped(5),
            new GuardEngineFaulted(),
            new GuardFaultTimeoutElapsed(),
            new GuardEngineRecovered(OperationId: 2),
            new UnsealRequested("op-uid-501"),
            new EmergencyUnseal("op-uid-501"),
            new GuardTeardownCompleted(OperationId: 1),
            new GuardTeardownPartialFailure(OperationId: 1, Detail: "dns cleanup failed"),
        ];

        foreach (var phase in Enum.GetValues<GuardPhase>())
        {
            var state = new GuardState(
                phase,
                OperationId: 1,
                ConfiguredMode: GuardMode.GuardTunnel,
                FaultPolicy: GuardFaultPolicy.HoldUntilUnseal,
                FaultReleaseTimeout: TimeSpan.FromSeconds(30),
                BlockIpv6: true,
                GuardInterfaceName: "utun9",
                SessionDnsKey: "State:/Network/Service/sb/DNS",
                ExpectsSessionDns: true,
                TunnelOpened: true,
                DnsRegistered: true);

            foreach (var evt in allEvents)
            {
                var result = NetworkGuardFsm.Step(state, evt, T0);
                Assert.NotNull(result);
                Assert.Equal(NetworkGuardFsm.Name, result.Record.MachineName);
                if (!result.Accepted)
                {
                    Assert.Equal(state, result.NextState);
                    Assert.Empty(result.Effects);
                }
            }
        }
    }

    [Fact]
    public void Activating_RequiresBothTunnelOpenedAndSessionDnsRegistered_AndRejectsStaleOperationId()
    {
        var act = NetworkGuardFsm.Step(
            GuardState.Initial,
            new ActivateGuard(OperationId: 1, BlockIpv6: true, DnsTarget: "198.18.0.2"),
            T0);

        Assert.True(act.Accepted);
        Assert.Equal(GuardPhase.Activating, act.NextState.Phase);
        Assert.Contains(act.Effects, static e => e is OpenGuardTunnelEffect { OperationId: 1, BlockIpv6: true });
        Assert.Contains(act.Effects, static e => e is StartSessionDnsOverrideEffect { OperationId: 1, DnsTarget: "198.18.0.2" });

        // Stale opId callbacks rejected.
        Assert.False(NetworkGuardFsm.Step(act.NextState, new GuardTunnelOpened(OperationId: 99, InterfaceName: "utun9"), T0).Accepted);
        Assert.False(NetworkGuardFsm.Step(act.NextState, new SessionDnsRegistered(OperationId: 99, SessionDnsKey: "key"), T0).Accepted);

        // Tunnel opened alone keeps phase Activating without NotifyGuardReadyEffect.
        var tunnelOpened = NetworkGuardFsm.Step(act.NextState, new GuardTunnelOpened(OperationId: 1, InterfaceName: "utun9"), T0);
        Assert.True(tunnelOpened.Accepted);
        Assert.Equal(GuardPhase.Activating, tunnelOpened.NextState.Phase);
        Assert.True(tunnelOpened.NextState.TunnelOpened);
        Assert.False(tunnelOpened.NextState.DnsRegistered);
        Assert.DoesNotContain(tunnelOpened.Effects, static e => e is NotifyGuardReadyEffect);

        // Session DNS registered completes readiness gate -> GuardTunnelActive + NotifyGuardReady.
        var dnsRegistered = NetworkGuardFsm.Step(
            tunnelOpened.NextState,
            new SessionDnsRegistered(OperationId: 1, SessionDnsKey: "State:/Network/Service/sb/DNS"),
            T0);

        Assert.True(dnsRegistered.Accepted);
        Assert.Equal(GuardPhase.GuardTunnelActive, dnsRegistered.NextState.Phase);
        Assert.True(dnsRegistered.NextState.TunnelOpened);
        Assert.True(dnsRegistered.NextState.DnsRegistered);
        Assert.Contains(dnsRegistered.Effects, static e => e is NotifyGuardReadyEffect { OperationId: 1, Active: true });
        Assert.Contains(dnsRegistered.Effects, static e => e is PublishGuardStatusEffect);

        // Dropped packet telemetry accumulates cleanly while active.
        var dropped = NetworkGuardFsm.Step(dnsRegistered.NextState, new GuardPacketsDropped(7), T0);
        Assert.True(dropped.Accepted);
        Assert.Equal(7L, dropped.NextState.DroppedPacketCount);
    }

    [Fact]
    public void GuardActivationFailed_TransitionsToFaultedOpenAndEmitsTeardown()
    {
        var activating = NetworkGuardFsm.Step(
            GuardState.Initial,
            new ActivateGuard(OperationId: 1, BlockIpv6: true, DnsTarget: "198.18.0.2"),
            T0).NextState;

        // Stale failure opId rejected.
        Assert.False(NetworkGuardFsm.Step(activating, new GuardActivationFailed(OperationId: 99, Reason: "stale"), T0).Accepted);

        var failed = NetworkGuardFsm.Step(activating, new GuardActivationFailed(OperationId: 1, Reason: "utun open failed"), T0);
        Assert.True(failed.Accepted);
        Assert.Equal(GuardPhase.FaultedOpen, failed.NextState.Phase);
        Assert.False(failed.NextState.TunnelOpened);
        Assert.False(failed.NextState.DnsRegistered);
        Assert.Contains(failed.Effects, static e => e is CloseGuardTunnelEffect);
        Assert.Contains(failed.Effects, static e => e is StopSessionDnsOverrideEffect);
        Assert.Contains(failed.Effects, static e => e is NotifyGuardFailedEffect { OperationId: 1, Reason: "utun open failed" });
        Assert.Contains(failed.Effects, static e => e is RecordGuardAuditEffect { Action: "GuardActivationFailed" });
    }

    [Fact]
    public void AntiLockout_UnsealAcceptedFromEveryPhaseIncludingOpenAndUnsealing_AndInvalidatesStaleActivationCallbacks()
    {
        foreach (var phase in Enum.GetValues<GuardPhase>())
        {
            var state = new GuardState(
                phase,
                OperationId: 10,
                ConfiguredMode: GuardMode.GuardTunnel,
                FaultPolicy: GuardFaultPolicy.HoldUntilUnseal,
                FaultReleaseTimeout: TimeSpan.FromSeconds(30),
                BlockIpv6: true,
                GuardInterfaceName: "utun8",
                SessionDnsKey: "State:/Network/Service/sb/DNS",
                ExpectsSessionDns: true,
                TunnelOpened: true,
                DnsRegistered: true);

            var res1 = NetworkGuardFsm.Step(state, new UnsealRequested("op-501"), T0);
            var res2 = NetworkGuardFsm.Step(state, new EmergencyUnseal("op-501"), T0);

            Assert.True(res1.Accepted, $"UnsealRequested rejected in phase {phase}");
            Assert.True(res2.Accepted, $"EmergencyUnseal rejected in phase {phase}");
            Assert.Equal(GuardPhase.Unsealing, res1.NextState.Phase);
            Assert.Equal(GuardPhase.Open, res1.NextState.TargetAfterUnseal);
            Assert.Equal(11L, res1.NextState.OperationId);
            Assert.Contains(res1.Effects, static e => e is CancelAllGuardTimersEffect);
            Assert.Contains(res1.Effects, static e => e is CloseGuardTunnelEffect);
            Assert.Contains(res1.Effects, static e => e is StopSessionDnsOverrideEffect);
            Assert.Contains(res1.Effects, static e => e is RestoreSystemProxyIfActiveEffect);

            // Stale activation callbacks for previous OperationId (10) are rejected.
            Assert.False(NetworkGuardFsm.Step(res1.NextState, new GuardTunnelOpened(OperationId: 10, InterfaceName: "utun8"), T0).Accepted);
            Assert.False(NetworkGuardFsm.Step(res1.NextState, new SessionDnsRegistered(OperationId: 10, SessionDnsKey: "key"), T0).Accepted);
            Assert.False(NetworkGuardFsm.Step(res1.NextState, new GuardTeardownCompleted(OperationId: 10), T0).Accepted);

            var done = NetworkGuardFsm.Step(res1.NextState, new GuardTeardownCompleted(OperationId: 11), T0);
            Assert.True(done.Accepted);
            Assert.Equal(GuardPhase.Open, done.NextState.Phase);
        }
    }

    [Fact]
    public void GuardTeardownPartialFailure_TransitionsToFaultedOpenWithAuditAndAlert()
    {
        var unsealing = NetworkGuardFsm.Step(GuardState.Initial, new UnsealRequested("op-501"), T0).NextState;
        Assert.Equal(GuardPhase.Unsealing, unsealing.Phase);

        Assert.False(NetworkGuardFsm.Step(unsealing, new GuardTeardownPartialFailure(OperationId: 99, Detail: "stale"), T0).Accepted);

        var partial = NetworkGuardFsm.Step(
            unsealing,
            new GuardTeardownPartialFailure(unsealing.OperationId, "SystemProxy restore failed"),
            T0);

        Assert.True(partial.Accepted);
        Assert.Equal(GuardPhase.FaultedOpen, partial.NextState.Phase);
        Assert.Contains(partial.Effects, static e => e is RecordGuardAuditEffect { Action: "GuardTeardownPartialFailure", Detail: "SystemProxy restore failed" });
        Assert.Contains(partial.Effects, static e => e is PublishGuardAlertEffect { Message: "SystemProxy restore failed" });
    }

    [Fact]
    public void FaultPolicies_HoldUntilUnsealVsReleaseAfterTimeout_AndGuardModeOff()
    {
        var configuredOff = NetworkGuardFsm.Step(
            GuardState.Initial,
            new ConfigureGuard(GuardMode.Off, GuardFaultPolicy.HoldUntilUnseal, TimeSpan.FromSeconds(30), BlockIpv6: false),
            T0);
        Assert.True(configuredOff.Accepted);
        var activatedOff = NetworkGuardFsm.Step(
            configuredOff.NextState,
            new ActivateGuard(OperationId: 1, BlockIpv6: false, DnsTarget: null),
            T0);
        Assert.True(activatedOff.Accepted);
        Assert.Equal(GuardPhase.Open, activatedOff.NextState.Phase);
        Assert.Contains(activatedOff.Effects, static e => e is NotifyGuardReadyEffect { OperationId: 1, Active: false });

        var holdState = new GuardState(
            GuardPhase.GuardTunnelActive,
            OperationId: 5,
            ConfiguredMode: GuardMode.GuardTunnel,
            FaultPolicy: GuardFaultPolicy.HoldUntilUnseal,
            ExpectsSessionDns: true,
            TunnelOpened: true,
            DnsRegistered: true);

        var holding = NetworkGuardFsm.Step(holdState, new GuardEngineFaulted(), T0);
        Assert.Equal(GuardPhase.HoldingOnFault, holding.NextState.Phase);
        Assert.DoesNotContain(holding.Effects, static e => e is StartFaultReleaseTimerEffect);

        var timeoutRejected = NetworkGuardFsm.Step(holding.NextState, new GuardFaultTimeoutElapsed(), T0);
        Assert.False(timeoutRejected.Accepted);

        var recovered = NetworkGuardFsm.Step(holding.NextState, new GuardEngineRecovered(OperationId: 6), T0);
        Assert.True(recovered.Accepted);
        Assert.Equal(GuardPhase.GuardTunnelActive, recovered.NextState.Phase);
        Assert.Contains(recovered.Effects, static e => e is CancelFaultReleaseTimerEffect);

        var releaseState = new GuardState(
            GuardPhase.GuardTunnelActive,
            OperationId: 5,
            ConfiguredMode: GuardMode.GuardTunnel,
            FaultPolicy: GuardFaultPolicy.ReleaseAfterTimeout,
            FaultReleaseTimeout: TimeSpan.FromSeconds(30),
            ExpectsSessionDns: true,
            TunnelOpened: true,
            DnsRegistered: true);

        var holdingWithTimer = NetworkGuardFsm.Step(releaseState, new GuardEngineFaulted(), T0);
        Assert.Contains(holdingWithTimer.Effects, static e => e is StartFaultReleaseTimerEffect { Duration.TotalSeconds: 30 });

        var released = NetworkGuardFsm.Step(holdingWithTimer.NextState, new GuardFaultTimeoutElapsed(), T0);
        Assert.True(released.Accepted);
        Assert.Equal(GuardPhase.Unsealing, released.NextState.Phase);
        Assert.Equal(GuardPhase.FaultedOpen, released.NextState.TargetAfterUnseal);

        var done = NetworkGuardFsm.Step(released.NextState, new GuardTeardownCompleted(released.NextState.OperationId), T0);
        Assert.True(done.Accepted);
        Assert.Equal(GuardPhase.FaultedOpen, done.NextState.Phase);
    }

    [Fact]
    public void ConfigureGuard_UpdatesFaultPolicyInPlaceWhileActive_AndRejectsModeIpv6OrInvalidTimeoutChanges()
    {
        var active = new GuardState(
            GuardPhase.GuardTunnelActive,
            OperationId: 7,
            ConfiguredMode: GuardMode.GuardTunnel,
            FaultPolicy: GuardFaultPolicy.HoldUntilUnseal,
            FaultReleaseTimeout: TimeSpan.FromSeconds(30),
            BlockIpv6: true,
            GuardInterfaceName: "utun9",
            SessionDnsKey: "State:/Network/Service/sb/DNS",
            ExpectsSessionDns: true,
            TunnelOpened: true,
            DnsRegistered: true);

        Assert.False(NetworkGuardFsm.IsValidConfiguration(GuardMode.GuardTunnel, GuardFaultPolicy.ReleaseAfterTimeout, TimeSpan.FromSeconds(1)));
        Assert.False(NetworkGuardFsm.IsValidConfiguration(GuardMode.GuardTunnel, GuardFaultPolicy.ReleaseAfterTimeout, NetworkGuardFsm.MaxFaultReleaseTimeout + TimeSpan.FromSeconds(1)));
        Assert.True(NetworkGuardFsm.IsValidConfiguration(GuardMode.GuardTunnel, GuardFaultPolicy.ReleaseAfterTimeout, TimeSpan.FromSeconds(45)));

        var inPlace = NetworkGuardFsm.Step(
            active,
            new ConfigureGuard(GuardMode.GuardTunnel, GuardFaultPolicy.ReleaseAfterTimeout, TimeSpan.FromSeconds(45), BlockIpv6: true),
            T0);
        Assert.True(inPlace.Accepted);
        Assert.Equal(GuardPhase.GuardTunnelActive, inPlace.NextState.Phase);
        Assert.Equal(GuardFaultPolicy.ReleaseAfterTimeout, inPlace.NextState.FaultPolicy);
        Assert.Equal(TimeSpan.FromSeconds(45), inPlace.NextState.EffectiveFaultReleaseTimeout);
        Assert.DoesNotContain(inPlace.Effects, static e => e is CloseGuardTunnelEffect or StopSessionDnsOverrideEffect);

        // Changing mode, BlockIpv6, or supplying an out-of-bounds timeout while active must be rejected without teardown.
        Assert.False(NetworkGuardFsm.Step(active, new ConfigureGuard(GuardMode.Off, GuardFaultPolicy.HoldUntilUnseal, TimeSpan.FromSeconds(30), BlockIpv6: true), T0).Accepted);
        Assert.False(NetworkGuardFsm.Step(active, new ConfigureGuard(GuardMode.GuardTunnel, GuardFaultPolicy.HoldUntilUnseal, TimeSpan.FromSeconds(30), BlockIpv6: false), T0).Accepted);
        Assert.False(NetworkGuardFsm.Step(active, new ConfigureGuard(GuardMode.GuardTunnel, GuardFaultPolicy.ReleaseAfterTimeout, TimeSpan.FromSeconds(1), BlockIpv6: true), T0).Accepted);
    }

    [Theory]
    [InlineData(GuardPhase.GuardTunnelActive)]
    [InlineData(GuardPhase.HoldingOnFault)]
    public void ReconfigureActiveGuard_UpdatesIpv6DnsAndPolicyInPlaceWithoutClosingGuard(GuardPhase phase)
    {
        var active = new GuardState(
            phase,
            OperationId: 7,
            ConfiguredMode: GuardMode.GuardTunnel,
            FaultPolicy: GuardFaultPolicy.HoldUntilUnseal,
            FaultReleaseTimeout: TimeSpan.FromSeconds(30),
            BlockIpv6: true,
            GuardInterfaceName: "utun9",
            SessionDnsKey: "State:/Network/Service/sb/DNS",
            ExpectsSessionDns: true,
            TunnelOpened: true,
            DnsRegistered: true);

        // Matching OperationId updates in place without closing utun_guard.
        var updated = NetworkGuardFsm.Step(
            active,
            new ReconfigureActiveGuard(7, GuardFaultPolicy.ReleaseAfterTimeout, TimeSpan.FromSeconds(60), BlockIpv6: false, "State:/Network/Service/sb/DNS-2"),
            T0);

        Assert.True(updated.Accepted);
        Assert.Equal(phase, updated.NextState.Phase);
        Assert.Equal(7L, updated.NextState.OperationId);
        Assert.False(updated.NextState.BlockIpv6);
        Assert.Equal(GuardFaultPolicy.ReleaseAfterTimeout, updated.NextState.FaultPolicy);
        Assert.Equal(TimeSpan.FromSeconds(60), updated.NextState.EffectiveFaultReleaseTimeout);
        Assert.Equal("State:/Network/Service/sb/DNS-2", updated.NextState.SessionDnsKey);
        Assert.DoesNotContain(updated.Effects, static e => e is CloseGuardTunnelEffect or StopSessionDnsOverrideEffect);
        if (phase == GuardPhase.HoldingOnFault)
        {
            Assert.Contains(updated.Effects, static e => e is CancelAllGuardTimersEffect);
            Assert.Contains(updated.Effects, static e => e is StartFaultReleaseTimerEffect { Duration.TotalSeconds: 60 });

            var holdPolicy = NetworkGuardFsm.Step(
                updated.NextState,
                new ReconfigureActiveGuard(7, GuardFaultPolicy.HoldUntilUnseal, TimeSpan.FromSeconds(30), BlockIpv6: false, "State:/Network/Service/sb/DNS-2"),
                T0);
            Assert.True(holdPolicy.Accepted);
            Assert.Contains(holdPolicy.Effects, static e => e is CancelAllGuardTimersEffect);
            Assert.DoesNotContain(holdPolicy.Effects, static e => e is StartFaultReleaseTimerEffect);
        }

        // Stale/mismatched OperationId and Open phase must be rejected.
        Assert.False(NetworkGuardFsm.Step(active,
            new ReconfigureActiveGuard(8, GuardFaultPolicy.HoldUntilUnseal, TimeSpan.FromSeconds(30), BlockIpv6: true, null), T0).Accepted);
        Assert.False(NetworkGuardFsm.Step(GuardState.Initial,
            new ReconfigureActiveGuard(0, GuardFaultPolicy.HoldUntilUnseal, TimeSpan.FromSeconds(30), BlockIpv6: true, null), T0).Accepted);
    }
}
