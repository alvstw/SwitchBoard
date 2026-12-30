using SwitchBoard.Kernel.Fsm;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Domain.Posture;

namespace SwitchBoard.Machine.Tests;

public sealed class MachinePostureFsmTests
{
    private static readonly FsmClock T0 = new(new DateTimeOffset(2026, 12, 12, 0, 0, 0, TimeSpan.Zero), TimeSpan.Zero);

    [Fact]
    public void CartesianStateEventMatrix_NeverThrows_AndRejectsIllegalPairsCleanly()
    {
        var samplePosture = MachinePosture.From(T0.UtcNow, []);
        MachinePostureEvent[] allEvents =
        [
            new PostureScanRequested(),
            new PostureTimerTick(),
            new PostureScanCompleted(samplePosture),
            new PostureScanFailed("timeout"),
        ];

        TimeSpan?[] schedules = [null, T0.MonotonicNow + MachinePostureFsm.ScanInterval];

        foreach (var phase in Enum.GetValues<MachinePosturePhase>())
        {
            foreach (var nextSchedule in schedules)
            {
                var state = new MachinePostureState(phase, NextScheduledScanMonotonic: nextSchedule);
                foreach (var evt in allEvents)
                {
                    var result = MachinePostureFsm.Step(state, evt, T0);
                    Assert.NotNull(result);
                    Assert.Equal(MachinePostureFsm.Name, result.Record.MachineName);
                    Assert.Equal(phase.ToString(), result.Record.FromState);
                    Assert.Equal(evt.GetType().Name, result.Record.EventName);
                    if (!result.Accepted)
                    {
                        Assert.Equal(state, result.NextState);
                        Assert.Empty(result.Effects);
                    }
                    else
                    {
                        Assert.Equal(result.NextState.Phase.ToString(), result.Record.ToState);
                    }
                }
            }
        }
    }

    [Fact]
    public void ConservativeClassification_RegressionAlert_AndMonotonicTickGuard()
    {
        var verifiedOn = VerifiedVersions.Of("27.0", "27.2");
        var v271 = MacOSVersion.Create("27.1").Value;
        var v280 = MacOSVersion.Create("28.0").Value;

        // 1. All protected -> Protected, and overlapping scan requests/ticks are rejected while Scanning
        var allProtected = BuildPosture(v271, verifiedOn, exposeRemoteLogin: false);
        var scanning = MachinePostureFsm.Step(MachinePostureState.Initial, new PostureScanRequested(), T0);
        Assert.True(scanning.Accepted);
        Assert.False(string.IsNullOrWhiteSpace(scanning.Record.Detail));
        Assert.Equal(MachinePosturePhase.Scanning, scanning.NextState.Phase);
        var scanEffect = Assert.Single(scanning.Effects);
        Assert.Equal(new RunPostureScanEffect(MachinePostureFsm.PerSourceDeadline), scanEffect);

        var overlapRequest = MachinePostureFsm.Step(scanning.NextState, new PostureScanRequested(), T0);
        Assert.False(overlapRequest.Accepted);
        Assert.Equal(scanning.NextState, overlapRequest.NextState);
        Assert.Empty(overlapRequest.Effects);

        var overlapTick = MachinePostureFsm.Step(scanning.NextState, new PostureTimerTick(), T0);
        Assert.False(overlapTick.Accepted);
        Assert.Equal(scanning.NextState, overlapTick.NextState);
        Assert.Empty(overlapTick.Effects);

        var protectedRes = MachinePostureFsm.Step(scanning.NextState, new PostureScanCompleted(allProtected), T0);
        Assert.True(protectedRes.Accepted);
        Assert.False(string.IsNullOrWhiteSpace(protectedRes.Record.Detail));
        Assert.DoesNotContain("admin", protectedRes.Record.Detail, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(MachinePosturePhase.Protected, protectedRes.NextState.Phase);
        Assert.Equal(MachinePosturePhase.Protected, protectedRes.NextState.LastCompletedPhase);
        Assert.Equal(allProtected, protectedRes.NextState.LastPosture);
        Assert.Equal(T0.UtcNow, protectedRes.NextState.LastScanAtUtc);
        Assert.Equal(T0.MonotonicNow + MachinePostureFsm.ScanInterval, protectedRes.NextState.NextScheduledScanMonotonic);
        Assert.Empty(protectedRes.Effects);

        // Monotonic timer guard: UtcNow +1h while MonotonicNow only +5m -> Rejected
        var earlyWallJump = new FsmClock(T0.UtcNow.AddHours(1), TimeSpan.FromMinutes(5));
        Assert.False(MachinePostureFsm.Step(protectedRes.NextState, new PostureTimerTick(), earlyWallJump).Accepted);

        // Backward wall-clock jump with elapsed MonotonicNow (+15m) -> Accepted
        var backwardWallJump = new FsmClock(T0.UtcNow.AddHours(-2), TimeSpan.FromMinutes(15));
        var backwardTickRes = MachinePostureFsm.Step(protectedRes.NextState, new PostureTimerTick(), backwardWallJump);
        Assert.True(backwardTickRes.Accepted);
        Assert.Equal(MachinePosturePhase.Scanning, backwardTickRes.NextState.Phase);

        // 2. Unverified reading forces Incomplete (never Protected)
        var t15m = new FsmClock(T0.UtcNow.AddMinutes(15), TimeSpan.FromMinutes(15));
        var scan2 = MachinePostureFsm.Step(protectedRes.NextState, new PostureTimerTick(), t15m);
        Assert.True(scan2.Accepted);
        var unverifiedPosture = BuildPosture(v280, verifiedOn, exposeRemoteLogin: false);
        var incompleteUnverified = MachinePostureFsm.Step(scan2.NextState, new PostureScanCompleted(unverifiedPosture), t15m);
        Assert.Equal(MachinePosturePhase.Incomplete, incompleteUnverified.NextState.Phase);
        Assert.Empty(incompleteUnverified.Effects);

        // 3. NotRead reading forces Incomplete (never Protected)
        var scan3 = MachinePostureFsm.Step(protectedRes.NextState, new PostureScanRequested(), t15m);
        Assert.True(scan3.Accepted);
        var notReadPosture = BuildPosture(v271, verifiedOn, exposeRemoteLogin: false, unreadProtection: Protection.Gatekeeper);
        var incompleteNotRead = MachinePostureFsm.Step(scan3.NextState, new PostureScanCompleted(notReadPosture), t15m);
        Assert.Equal(MachinePosturePhase.Incomplete, incompleteNotRead.NextState.Phase);
        Assert.Empty(incompleteNotRead.Effects);

        // 4. Scan failure transitions to Incomplete and schedules next scan on monotonic clock
        var failedScan = MachinePostureFsm.Step(scan3.NextState, new PostureScanFailed("source timed out"), t15m);
        Assert.True(failedScan.Accepted);
        Assert.Equal("posture scan failed", failedScan.Record.Detail);
        Assert.Equal(MachinePosturePhase.Incomplete, failedScan.NextState.Phase);
        Assert.Equal(t15m.MonotonicNow + MachinePostureFsm.ScanInterval, failedScan.NextState.NextScheduledScanMonotonic);
        Assert.Empty(failedScan.Effects);

        // 5. Protected -> Exposed emits regression audit, domain event, and UI alert
        var scanFromProtected = MachinePostureFsm.Step(protectedRes.NextState, new PostureScanRequested(), t15m).NextState;
        var exposedPosture = BuildPosture(v271, verifiedOn, exposeRemoteLogin: true);
        var exposedRes = MachinePostureFsm.Step(scanFromProtected, new PostureScanCompleted(exposedPosture), t15m);
        Assert.Equal(MachinePosturePhase.Exposed, exposedRes.NextState.Phase);
        var auditEffect = Assert.Single(exposedRes.Effects.OfType<WritePostureRegressionAuditEffect>());
        Assert.Equal(1, auditEffect.ExposedCount);
        Assert.Equal([Protection.RemoteLogin], auditEffect.ExposedProtections);
        Assert.Contains("RemoteLogin", exposedRes.Record.Detail, StringComparison.Ordinal);
        Assert.DoesNotContain("admin", exposedRes.Record.Detail, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(exposedRes.Effects, e => e is PublishPostureUiAlertEffect);

        var regressionEventEffect = Assert.Single(exposedRes.Effects.OfType<PublishPostureRegressionEventEffect>());
        var onlyExposed = Assert.Single(regressionEventEffect.Event.ExposedProtections);
        Assert.Equal(Protection.RemoteLogin, onlyExposed);
        Assert.Equal(t15m.UtcNow, regressionEventEffect.Event.OccurredAtUtc);

        // 6. Exposed wins over NotRead when both appear together, and Exposed -> Exposed does not re-emit regression alerts
        var scanFromExposed = MachinePostureFsm.Step(exposedRes.NextState, new PostureScanRequested(), t15m).NextState;
        var exposedWithUnread = BuildPosture(v271, verifiedOn, exposeRemoteLogin: true, unreadProtection: Protection.Gatekeeper);
        var stillExposed = MachinePostureFsm.Step(scanFromExposed, new PostureScanCompleted(exposedWithUnread), t15m);
        Assert.Equal(MachinePosturePhase.Exposed, stillExposed.NextState.Phase);
        Assert.Empty(stillExposed.Effects);
    }

    private static MachinePosture BuildPosture(
        MacOSVersion runningOn,
        VerifiedVersions verifiedOn,
        bool exposeRemoteLogin,
        Protection? unreadProtection = null)
    {
        var readings = new List<PostureReading>();
        foreach (var facts in ProtectionFacts.All)
        {
            if (unreadProtection == facts.Protection)
            {
                readings.Add(PostureReading
                    .NotRead(facts.Protection, NotReadReason.Refused, "probe", T0.UtcNow, "refused")
                    .TakenOn(runningOn, verifiedOn));
                continue;
            }

            PostureReading reading = facts.Protection switch
            {
                Protection.MalwareDefinitions or Protection.MalwareRemover => PostureReading.Versioned(
                    facts.Protection,
                    DataVersion.Create("5300").Value,
                    "xprotect",
                    T0.UtcNow,
                    "ok"),
                Protection.Administrators => PostureReading.OfMembers(
                    facts.Protection,
                    [AccountName.Create("admin").Value],
                    "dscl",
                    T0.UtcNow,
                    "1 admin"),
                Protection.RemoteLogin => PostureReading.Switched(
                    facts.Protection,
                    on: exposeRemoteLogin,
                    "remote-login-probe",
                    T0.UtcNow,
                    exposeRemoteLogin ? "on" : "off"),
                _ => PostureReading.Switched(
                    facts.Protection,
                    on: facts.Sense == ProtectionSense.OnProtects,
                    "src",
                    T0.UtcNow,
                    "ok"),
            };

            readings.Add(reading.TakenOn(runningOn, verifiedOn));
        }

        return MachinePosture.From(T0.UtcNow, readings);
    }
}
