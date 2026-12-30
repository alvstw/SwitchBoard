using SwitchBoard.Kernel.Fsm;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Domain.Tampering;

namespace SwitchBoard.Machine.Tests;

public sealed class MachineTamperingFsmTests
{
    private static readonly FsmClock T0 = new(new DateTimeOffset(2026, 12, 12, 0, 0, 0, TimeSpan.Zero), TimeSpan.Zero);

    [Fact]
    public void CartesianStateEventMatrix_NeverThrows_AndRejectsIllegalPairsCleanly()
    {
        var inventory = BuildInventory(MacOSVersion.Create("27.1").Value, VerifiedVersions.Of("27.0", "27.2"), "v1"u8);
        var baseline = MachineBaseline.NeverApproved();
        var digest = inventory.Digest.Value;

        MachineTamperingEvent[] allEvents =
        [
            new TamperingScanRequested(),
            new TamperingTimerTick(),
            new TamperingScanCompleted(inventory, baseline, RootAnchorStatus.Matches),
            new TamperingScanCompleted(inventory, baseline, RootAnchorStatus.Mismatch),
            new TamperingScanCompleted(inventory, baseline, RootAnchorStatus.Unavailable),
            new TamperingScanCompleted(inventory, baseline, RootAnchorStatus.Missing),
            new TamperingScanCompleted(inventory, baseline, RootAnchorStatus.BaselineInvalid),
            new TamperingScanCompleted(inventory, baseline, (RootAnchorStatus)99),
            new TamperingScanFailed("err"),
            new ApproveBaselineRequested(digest, "operator"),
            new BaselineApprovalPersisted(digest),
            new BaselineApprovalPersistFailed("store error"),
            new RootBaselineAnchorPinned(digest),
            new RootBaselineAnchorFailed("anchor err"),
            new RootBaselineAnchorFailed("root unavailable", IsUnavailable: true),
        ];

        (string? PendingDigest, string? PendingActor)[] pendingVariants =
        [
            (null, null),
            (digest, "operator"),
        ];

        foreach (var phase in Enum.GetValues<MachineTamperingPhase>())
        {
            foreach (var (pendingDigest, pendingActor) in pendingVariants)
            {
                var state = new MachineTamperingState(
                    phase,
                    inventory,
                    PendingApprovalSeenDigest: pendingDigest,
                    PendingApprovalActor: pendingActor);

                foreach (var evt in allEvents)
                {
                    var result = MachineTamperingFsm.Step(state, evt, T0);
                    Assert.NotNull(result);
                    Assert.Equal(MachineTamperingFsm.Name, result.Record.MachineName);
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
    public void FiveWayRootAnchorStatus_DistinguishesMatchesMismatchUnavailableMissingAndBaselineInvalid()
    {
        var os = MacOSVersion.Create("27.1").Value;
        var verified = VerifiedVersions.Of("27.0", "27.2");
        var inventory = BuildInventory(os, verified, "clean"u8);
        var (baseline, _) = MachineBaseline.Approve(inventory, inventory.Digest, "operator", new FixedClock(T0.UtcNow)).Value;
        var expectedAnchor = baseline.ComputeAnchorDigest().Value;

        var scanning = MachineTamperingFsm.Step(MachineTamperingState.Initial, new TamperingScanRequested(), T0).NextState;

        // 1. Matches -> BaselineValid
        var validRes = MachineTamperingFsm.Step(
            scanning,
            new TamperingScanCompleted(inventory, baseline, RootAnchorStatus.Matches),
            T0);
        Assert.Equal(MachineTamperingPhase.BaselineValid, validRes.NextState.Phase);
        Assert.Equal(expectedAnchor, validRes.NextState.LastAnchorDigest);
        Assert.Empty(validRes.Effects);

        // 2. Mismatch -> AnchorMismatch + audit + critical alert
        var mismatchRes = MachineTamperingFsm.Step(
            scanning,
            new TamperingScanCompleted(inventory, baseline, RootAnchorStatus.Mismatch),
            T0);
        Assert.Equal(MachineTamperingPhase.AnchorMismatch, mismatchRes.NextState.Phase);
        Assert.Contains(mismatchRes.Effects, e => e is WriteAnchorMismatchAuditEffect);
        Assert.Contains(mismatchRes.Effects, e => e is PublishTamperingCriticalAlertEffect);

        // 3. BaselineInvalid -> AnchorMismatch + audit + critical alert
        var invalidRes = MachineTamperingFsm.Step(
            scanning,
            new TamperingScanCompleted(inventory, baseline, RootAnchorStatus.BaselineInvalid),
            T0);
        Assert.Equal(MachineTamperingPhase.AnchorMismatch, invalidRes.NextState.Phase);
        Assert.Contains(invalidRes.Effects, e => e is WriteAnchorMismatchAuditEffect);
        Assert.Contains(invalidRes.Effects, e => e is PublishTamperingCriticalAlertEffect);

        // 4. Missing when baseline store has approved sets -> AnchorMismatch + audit + critical alert
        var missingWithSetsRes = MachineTamperingFsm.Step(
            scanning,
            new TamperingScanCompleted(inventory, baseline, RootAnchorStatus.Missing),
            T0);
        Assert.Equal(MachineTamperingPhase.AnchorMismatch, missingWithSetsRes.NextState.Phase);
        Assert.Contains(missingWithSetsRes.Effects, e => e is WriteAnchorMismatchAuditEffect);
        Assert.Contains(missingWithSetsRes.Effects, e => e is PublishTamperingCriticalAlertEffect);

        // 5. Unavailable -> AnchorUnavailable (never BaselineValid, never critical tamper alert, preserves LastAnchorDigest)
        var scanningAfterValid = MachineTamperingFsm.Step(validRes.NextState, new TamperingScanRequested(), T0).NextState;
        var unavailableRes = MachineTamperingFsm.Step(
            scanningAfterValid,
            new TamperingScanCompleted(inventory, baseline, RootAnchorStatus.Unavailable),
            T0);
        Assert.Equal(MachineTamperingPhase.AnchorUnavailable, unavailableRes.NextState.Phase);
        Assert.Equal(expectedAnchor, unavailableRes.NextState.LastAnchorDigest);
        Assert.Equal(T0.MonotonicNow + MachineTamperingFsm.ScanInterval, unavailableRes.NextState.NextScheduledScanMonotonic);
        Assert.DoesNotContain(unavailableRes.Effects, e => e is WriteAnchorMismatchAuditEffect);
        Assert.DoesNotContain(unavailableRes.Effects, e => e is PublishTamperingCriticalAlertEffect);

        // Malformed baseline rows (NotUnderstood > 0) -> AnchorMismatch even if anchor status is Unavailable or Matches
        var corruptedBaseline = MachineBaseline.Stored(
            [new StoredSet("bad-guid", 1, T0.UtcNow, "op", "27.1")],
            []);
        var corruptedUnavailableRes = MachineTamperingFsm.Step(
            scanning,
            new TamperingScanCompleted(inventory, corruptedBaseline, RootAnchorStatus.Unavailable),
            T0);
        Assert.Equal(MachineTamperingPhase.AnchorMismatch, corruptedUnavailableRes.NextState.Phase);
        Assert.Equal(1, corruptedUnavailableRes.NextState.NotUnderstoodRowCount);
        Assert.Contains(corruptedUnavailableRes.Effects, e => e is WriteAnchorMismatchAuditEffect);
        Assert.Contains(corruptedUnavailableRes.Effects, e => e is PublishTamperingCriticalAlertEffect);

        var corruptedMatchesRes = MachineTamperingFsm.Step(
            scanning,
            new TamperingScanCompleted(inventory, corruptedBaseline, RootAnchorStatus.Matches),
            T0);
        Assert.Equal(MachineTamperingPhase.AnchorMismatch, corruptedMatchesRes.NextState.Phase);
        Assert.Contains(corruptedMatchesRes.Effects, e => e is PublishTamperingCriticalAlertEffect);
    }

    [Fact]
    public void FreshScanApproval_RejectsStaleSeenDigestWithEffect_AndSucceedsWhenFreshDigestMatches()
    {
        var os = MacOSVersion.Create("27.1").Value;
        var verified = VerifiedVersions.Of("27.0", "27.2");
        var inventoryV1 = BuildInventory(os, verified, "clean-v1"u8);
        var inventoryV2 = BuildInventory(os, verified, "drifted-v2"u8);
        var baseline = MachineBaseline.NeverApproved();

        var s = MachineTamperingFsm.Step(MachineTamperingState.Initial, new TamperingScanRequested(), T0).NextState;
        s = MachineTamperingFsm.Step(s, new TamperingScanCompleted(inventoryV1, baseline, RootAnchorStatus.Missing), T0).NextState;
        Assert.Equal(MachineTamperingPhase.Unapproved, s.Phase);

        // Invalid digest or blank actor rejected immediately
        Assert.False(MachineTamperingFsm.Step(s, new ApproveBaselineRequested("not-a-sha256", "operator"), T0).Accepted);
        Assert.False(MachineTamperingFsm.Step(s, new ApproveBaselineRequested(inventoryV1.Digest.Value, "   "), T0).Accepted);

        // Approval initiates a fresh scan before persisting baseline or pinning root anchor
        var staleApprovalReq = MachineTamperingFsm.Step(s, new ApproveBaselineRequested(inventoryV1.Digest.Value, "operator"), T0);
        Assert.True(staleApprovalReq.Accepted);
        Assert.Equal(MachineTamperingPhase.Scanning, staleApprovalReq.NextState.Phase);
        Assert.Equal(inventoryV1.Digest.Value, staleApprovalReq.NextState.PendingApprovalSeenDigest);
        Assert.Equal("operator", staleApprovalReq.NextState.PendingApprovalActor);
        Assert.Contains(staleApprovalReq.Effects, e => e is RunTamperingScanEffect);
        Assert.DoesNotContain(staleApprovalReq.Effects, e => e is PersistBaselineEffect);

        // Fresh scan returns different digest (inventoryV2) -> clears pending approval and emits RejectApprovalInventoryChangedEffect
        var changedScan = MachineTamperingFsm.Step(
            staleApprovalReq.NextState,
            new TamperingScanCompleted(inventoryV2, baseline, RootAnchorStatus.Missing),
            T0);
        Assert.True(changedScan.Accepted);
        Assert.Equal(MachineTamperingPhase.Unapproved, changedScan.NextState.Phase);
        Assert.Null(changedScan.NextState.PendingApprovalSeenDigest);
        Assert.Null(changedScan.NextState.PendingApprovalActor);
        Assert.Contains(
            changedScan.Effects,
            e => e is RejectApprovalInventoryChangedEffect { ExpectedDigest: var exp, ObservedDigest: var obs }
                 && exp == inventoryV1.Digest.Value
                 && obs == inventoryV2.Digest.Value);
        Assert.DoesNotContain(changedScan.Effects, e => e is PersistBaselineEffect);

        // Approval with matching fresh digest -> persists baseline -> pins root anchor -> verification scan
        var matchReq = MachineTamperingFsm.Step(changedScan.NextState, new ApproveBaselineRequested(inventoryV2.Digest.Value, "operator"), T0);
        Assert.True(matchReq.Accepted);
        Assert.Equal(MachineTamperingPhase.Scanning, matchReq.NextState.Phase);

        var freshMatch = MachineTamperingFsm.Step(
            matchReq.NextState,
            new TamperingScanCompleted(inventoryV2, baseline, RootAnchorStatus.Missing),
            T0);
        Assert.True(freshMatch.Accepted);
        Assert.NotEqual(MachineTamperingPhase.Scanning, freshMatch.NextState.Phase);
        Assert.Equal(inventoryV2.Digest.Value, freshMatch.NextState.PendingApprovalSeenDigest);
        Assert.Contains(
            freshMatch.Effects,
            e => e is PersistBaselineEffect { SeenDigest: var d, Actor: "operator" } && d == inventoryV2.Digest.Value);

        // Persistence failure clears pending approval without emitting tamper alerts
        var persistFailed = MachineTamperingFsm.Step(freshMatch.NextState, new BaselineApprovalPersistFailed("store unavailable"), T0);
        Assert.True(persistFailed.Accepted);
        Assert.Null(persistFailed.NextState.PendingApprovalSeenDigest);
        Assert.Null(persistFailed.NextState.PendingApprovalActor);
        Assert.Empty(persistFailed.Effects);

        var anchorDigest = Fingerprint.Of("anchor-bytes"u8).Value;
        var persisted = MachineTamperingFsm.Step(freshMatch.NextState, new BaselineApprovalPersisted(anchorDigest), T0);
        Assert.True(persisted.Accepted);
        Assert.Contains(persisted.Effects, e => e is PinRootBaselineAnchorEffect { BaselineAnchorDigest: var d } && d == anchorDigest);

        // Root temporarily unavailable during pin -> AnchorUnavailable without critical tamper alert
        var unavailablePin = MachineTamperingFsm.Step(
            persisted.NextState,
            new RootBaselineAnchorFailed("root socket offline", IsUnavailable: true),
            T0);
        Assert.True(unavailablePin.Accepted);
        Assert.Equal(MachineTamperingPhase.AnchorUnavailable, unavailablePin.NextState.Phase);
        Assert.Null(unavailablePin.NextState.PendingApprovalSeenDigest);
        Assert.DoesNotContain(unavailablePin.Effects, e => e is PublishTamperingCriticalAlertEffect);

        // Genuine root anchor failure -> AnchorMismatch + critical alert
        var failedPin = MachineTamperingFsm.Step(
            persisted.NextState,
            new RootBaselineAnchorFailed("root socket refused", IsUnavailable: false),
            T0);
        Assert.True(failedPin.Accepted);
        Assert.Equal(MachineTamperingPhase.AnchorMismatch, failedPin.NextState.Phase);
        Assert.Null(failedPin.NextState.PendingApprovalSeenDigest);
        Assert.Contains(failedPin.Effects, e => e is WriteAnchorMismatchAuditEffect);
        Assert.Contains(failedPin.Effects, e => e is PublishTamperingCriticalAlertEffect);

        // Successful root anchor pin -> clears pending approval and triggers verification scan
        var pinned = MachineTamperingFsm.Step(persisted.NextState, new RootBaselineAnchorPinned(anchorDigest), T0);
        Assert.True(pinned.Accepted);
        Assert.Equal(MachineTamperingPhase.Scanning, pinned.NextState.Phase);
        Assert.Null(pinned.NextState.PendingApprovalSeenDigest);
        Assert.Null(pinned.NextState.PendingApprovalActor);
        Assert.Equal(anchorDigest, pinned.NextState.LastAnchorDigest);
        Assert.Contains(pinned.Effects, e => e is RunTamperingScanEffect);
    }

    [Fact]
    public void MonotonicTimerGuard_DriftAndIncompleteClassification_EnforceInvariants()
    {
        var os = MacOSVersion.Create("27.1").Value;
        var unverifiedOs = MacOSVersion.Create("28.0").Value;
        var verified = VerifiedVersions.Of("27.0", "27.2");
        var cleanInventory = BuildInventory(os, verified, "clean"u8);
        var (baseline, _) = MachineBaseline.Approve(cleanInventory, cleanInventory.Digest, "operator", new FixedClock(T0.UtcNow)).Value;

        var scanning = MachineTamperingFsm.Step(MachineTamperingState.Initial, new TamperingScanRequested(), T0);
        Assert.True(scanning.Accepted);
        Assert.False(string.IsNullOrWhiteSpace(scanning.Record.Detail));
        Assert.False(MachineTamperingFsm.Step(scanning.NextState, new TamperingScanRequested(), T0).Accepted);
        Assert.False(MachineTamperingFsm.Step(scanning.NextState, new TamperingTimerTick(), T0).Accepted);

        var valid = MachineTamperingFsm.Step(
            scanning.NextState,
            new TamperingScanCompleted(cleanInventory, baseline, RootAnchorStatus.Matches),
            T0);
        Assert.Equal(MachineTamperingPhase.BaselineValid, valid.NextState.Phase);
        Assert.False(string.IsNullOrWhiteSpace(valid.Record.Detail));
        Assert.DoesNotContain("com.example.item", valid.Record.Detail, StringComparison.Ordinal);
        Assert.Equal(T0.MonotonicNow + MachineTamperingFsm.ScanInterval, valid.NextState.NextScheduledScanMonotonic);

        // Monotonic clock guard rejects early tick despite +1h wall-clock jump
        var earlyWallJump = new FsmClock(T0.UtcNow.AddHours(1), TimeSpan.FromMinutes(5));
        Assert.False(MachineTamperingFsm.Step(valid.NextState, new TamperingTimerTick(), earlyWallJump).Accepted);

        // Monotonic clock guard accepts tick at ScanInterval even if wall clock moved backward
        var backwardWallAtInterval = new FsmClock(T0.UtcNow.AddHours(-1), MachineTamperingFsm.ScanInterval);
        var dueTick = MachineTamperingFsm.Step(valid.NextState, new TamperingTimerTick(), backwardWallAtInterval);
        Assert.True(dueTick.Accepted);
        Assert.Equal(MachineTamperingPhase.Scanning, dueTick.NextState.Phase);
        Assert.Contains(dueTick.Effects, e => e is RunTamperingScanEffect);

        // Drift classification emits drift audit and tampering alert
        var driftedInventory = BuildInventory(os, verified, "tampered"u8);
        var drifted = MachineTamperingFsm.Step(
            dueTick.NextState,
            new TamperingScanCompleted(driftedInventory, baseline, RootAnchorStatus.Matches),
            backwardWallAtInterval);
        Assert.Equal(MachineTamperingPhase.Drifted, drifted.NextState.Phase);
        var driftEffect = Assert.Single(drifted.Effects.OfType<WriteTamperingDriftAuditEffect>());
        Assert.Equal(8, driftEffect.ChangedSetCount);
        Assert.Contains("LaunchItems (+0/-0/~1)", driftEffect.Summary, StringComparison.Ordinal);
        Assert.DoesNotContain("com.example.item", driftEffect.Summary, StringComparison.Ordinal);
        Assert.Contains("LaunchItems (+0/-0/~1)", drifted.Record.Detail, StringComparison.Ordinal);
        Assert.DoesNotContain("com.example.item", drifted.Record.Detail, StringComparison.Ordinal);
        Assert.Contains(drifted.Effects, e => e is PublishTamperingAlertEffect);

        // Unverified readings yield Incomplete rather than BaselineValid
        var unverifiedInventory = BuildInventory(unverifiedOs, verified, "clean"u8);
        var scanForUnverified = MachineTamperingFsm.Step(valid.NextState, new TamperingScanRequested(), T0).NextState;
        var incompleteUnverified = MachineTamperingFsm.Step(
            scanForUnverified,
            new TamperingScanCompleted(unverifiedInventory, baseline, RootAnchorStatus.Matches),
            T0);
        Assert.Equal(MachineTamperingPhase.Incomplete, incompleteUnverified.NextState.Phase);
        Assert.False(string.IsNullOrWhiteSpace(incompleteUnverified.Record.Detail));
        Assert.Empty(incompleteUnverified.Effects);

        // Unread set yields Incomplete rather than BaselineValid
        var member = new WatchedMember(MemberIdentity.Create("com.example.item").Value, Fingerprint.Of("clean"u8));
        var readingsWithUnread = Enum.GetValues<WatchedSet>()
            .Select(set => set == WatchedSet.LaunchItems
                ? SetReading.NotRead(set, NotReadReason.Refused, "reader", T0.UtcNow, "refused").TakenOn(os, verified)
                : SetReading.Of(set, [member], "reader", T0.UtcNow, "ok").TakenOn(os, verified))
            .ToList();
        var incompleteInventory = Inventory.From(T0.UtcNow, os, readingsWithUnread);
        var incompleteUnread = MachineTamperingFsm.Step(
            scanForUnverified,
            new TamperingScanCompleted(incompleteInventory, baseline, RootAnchorStatus.Matches),
            T0);
        Assert.Equal(MachineTamperingPhase.Incomplete, incompleteUnread.NextState.Phase);
        Assert.False(string.IsNullOrWhiteSpace(incompleteUnread.Record.Detail));
        Assert.Empty(incompleteUnread.Effects);
    }

    private static Inventory BuildInventory(MacOSVersion runningOn, VerifiedVersions verifiedOn, ReadOnlySpan<byte> payload)
    {
        var member = new WatchedMember(MemberIdentity.Create("com.example.item").Value, Fingerprint.Of(payload));
        var readings = Enum.GetValues<WatchedSet>()
            .Select(set => SetReading.Of(set, [member], "reader", T0.UtcNow, "ok").TakenOn(runningOn, verifiedOn))
            .ToList();

        return Inventory.From(T0.UtcNow, runningOn, readings);
    }

    private sealed class FixedClock(DateTimeOffset utcNow) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => utcNow;
    }
}
