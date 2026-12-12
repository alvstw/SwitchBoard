using SwitchBoard.Kernel.Fsm;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Mihomo;

namespace SwitchBoard.Network.Tests.Fsm;

public sealed class ConfigRevisionFsmTests
{
    private static readonly FsmClock T0 = new(new DateTimeOffset(2026, 12, 12, 0, 0, 0, TimeSpan.Zero), TimeSpan.Zero);

    [Fact]
    public void CartesianStateEventMatrix_NeverThrows_AndRejectsIllegalPairsCleanly()
    {
        ConfigRevisionEvent[] allEvents =
        [
            new SubmitRevision(OperationId: 10, Revision: 10, ExpectedActiveRevision: 5, MihomoReleaseCatalog.Arm64ArchiveSha256Hex, RequiresRestart: false),
            new RevisionFilesWritten(OperationId: 1),
            new RevisionStageFailed(OperationId: 1, Reason: "io err"),
            new RevisionValidationPassed(OperationId: 1),
            new RevisionValidationFailed(OperationId: 1, Reason: "engine validation failed"),
            new RevisionApplySucceeded(OperationId: 1),
            new RevisionApplyFailed(OperationId: 1, Reason: "reload err"),
            new RevisionLiveCheckPassed(OperationId: 1),
            new RevisionVerifyTimerElapsed(OperationId: 1),
            new RevisionLiveCheckFailed(OperationId: 1, Reason: "live err"),
            new RevisionRollbackRequested(OperationId: 11, TargetRevision: 4),
            new RevisionRollbackCompleted(OperationId: 1),
            new RevisionRollbackFailed(OperationId: 1, Reason: "rb err"),
        ];

        foreach (var phase in Enum.GetValues<ConfigRevisionPhase>())
        {
            var state = new ConfigRevisionState(
                phase,
                OperationId: 1,
                ActiveRevision: 5,
                PreviousGoodRevision: 4,
                InFlightRevision: 6,
                RollbackTargetRevision: 4);

            foreach (var evt in allEvents)
            {
                var result = ConfigRevisionFsm.Step(state, evt, T0);
                Assert.NotNull(result);
                Assert.Equal(ConfigRevisionFsm.Name, result.Record.MachineName);
                if (!result.Accepted)
                {
                    Assert.Equal(state, result.NextState);
                    Assert.Empty(result.Effects);
                }
            }
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void HappyPath_RequiresLiveCheckBeforeTimerCommit_AndKeepsPreviousGoodDistinctAcrossRevisions(bool requiresRestart)
    {
        // Revision 1 (initial)
        var s0 = ConfigRevisionState.Initial;
        var s1 = ConfigRevisionFsm.Step(
            s0,
            new SubmitRevision(OperationId: 1, Revision: 1, ExpectedActiveRevision: 0, MihomoReleaseCatalog.Arm64ArchiveSha256Hex, requiresRestart),
            T0);
        Assert.True(s1.Accepted);
        Assert.Equal(ConfigRevisionPhase.Staging, s1.NextState.Phase);
        Assert.Contains(s1.Effects, static e => e is VerifyCompiledConfigEffect { Revision: 1 });
        Assert.Contains(s1.Effects, static e => e is WriteImmutableRevisionEffect { Revision: 1 });

        var s2 = ConfigRevisionFsm.Step(s1.NextState, new RevisionFilesWritten(OperationId: 1), T0);
        Assert.Equal(ConfigRevisionPhase.Validating, s2.NextState.Phase);
        Assert.Contains(s2.Effects, static e => e is ValidateEngineConfigEffect { Revision: 1 });

        var s3 = ConfigRevisionFsm.Step(s2.NextState, new RevisionValidationPassed(OperationId: 1), T0);
        Assert.Equal(ConfigRevisionPhase.Applying, s3.NextState.Phase);
        if (requiresRestart)
        {
            Assert.Contains(s3.Effects, static e => e is RequestEngineRestartEffect { OperationId: 1 });
        }
        else
        {
            Assert.Contains(s3.Effects, static e => e is RequestEngineHotReloadEffect { OperationId: 1 });
        }

        var s4 = ConfigRevisionFsm.Step(s3.NextState, new RevisionApplySucceeded(OperationId: 1), T0);
        Assert.Equal(ConfigRevisionPhase.Verifying, s4.NextState.Phase);
        Assert.False(s4.NextState.LiveHealthObserved);
        Assert.Contains(s4.Effects, static e => e is StartLiveVerifyTimerEffect { OperationId: 1, Duration.TotalSeconds: 15 });

        // Positive live health does NOT commit early; it marks LiveHealthObserved for the 15s window.
        var s5 = ConfigRevisionFsm.Step(s4.NextState, new RevisionLiveCheckPassed(OperationId: 1), T0);
        Assert.True(s5.Accepted);
        Assert.Equal(ConfigRevisionPhase.Verifying, s5.NextState.Phase);
        Assert.True(s5.NextState.LiveHealthObserved);
        Assert.Empty(s5.Effects);

        var rev1Committed = ConfigRevisionFsm.Step(s5.NextState, new RevisionVerifyTimerElapsed(OperationId: 1), T0);
        Assert.True(rev1Committed.Accepted);
        Assert.Equal(ConfigRevisionPhase.Committed, rev1Committed.NextState.Phase);
        Assert.Equal(1L, rev1Committed.NextState.ActiveRevision);
        Assert.Equal(0L, rev1Committed.NextState.PreviousGoodRevision);
        Assert.Contains(rev1Committed.Effects, static e => e is UpdateLkgSymlinkAtomicEffect { Revision: 1 });
        Assert.Contains(rev1Committed.Effects, static e => e is PruneOldRevisionsEffect { KeepCount: 20 });

        // Revision 2 -> PreviousGoodRevision becomes 1, strictly distinct from ActiveRevision 2.
        var r2 = ConfigRevisionFsm.Step(
            rev1Committed.NextState,
            new SubmitRevision(OperationId: 2, Revision: 2, ExpectedActiveRevision: 1, MihomoReleaseCatalog.Arm64ArchiveSha256Hex, requiresRestart),
            T0).NextState;
        r2 = ConfigRevisionFsm.Step(r2, new RevisionFilesWritten(OperationId: 2), T0).NextState;
        r2 = ConfigRevisionFsm.Step(r2, new RevisionValidationPassed(OperationId: 2), T0).NextState;
        r2 = ConfigRevisionFsm.Step(r2, new RevisionApplySucceeded(OperationId: 2), T0).NextState;
        r2 = ConfigRevisionFsm.Step(r2, new RevisionLiveCheckPassed(OperationId: 2), T0).NextState;
        var rev2Committed = ConfigRevisionFsm.Step(r2, new RevisionVerifyTimerElapsed(OperationId: 2), T0);

        Assert.True(rev2Committed.Accepted);
        Assert.Equal(ConfigRevisionPhase.Committed, rev2Committed.NextState.Phase);
        Assert.Equal(2L, rev2Committed.NextState.ActiveRevision);
        Assert.Equal(1L, rev2Committed.NextState.PreviousGoodRevision);
        Assert.NotEqual(rev2Committed.NextState.ActiveRevision, rev2Committed.NextState.PreviousGoodRevision);
    }

    [Fact]
    public void VerifyTimerElapsedWithoutPositiveLiveCheck_TriggersAutomaticRollback()
    {
        var committed = new ConfigRevisionState(
            ConfigRevisionPhase.Committed,
            OperationId: 1,
            ActiveRevision: 1,
            PreviousGoodRevision: 0);

        var s = ConfigRevisionFsm.Step(
            committed,
            new SubmitRevision(OperationId: 2, Revision: 2, ExpectedActiveRevision: 1, MihomoReleaseCatalog.Arm64ArchiveSha256Hex, RequiresRestart: false),
            T0).NextState;
        s = ConfigRevisionFsm.Step(s, new RevisionFilesWritten(OperationId: 2), T0).NextState;
        s = ConfigRevisionFsm.Step(s, new RevisionValidationPassed(OperationId: 2), T0).NextState;
        s = ConfigRevisionFsm.Step(s, new RevisionApplySucceeded(OperationId: 2), T0).NextState;
        Assert.Equal(ConfigRevisionPhase.Verifying, s.Phase);
        Assert.False(s.LiveHealthObserved);

        // Timer elapses with NO RevisionLiveCheckPassed -> rolls back automatically.
        var timedOut = ConfigRevisionFsm.Step(s, new RevisionVerifyTimerElapsed(OperationId: 2), T0);
        Assert.True(timedOut.Accepted);
        Assert.Equal(ConfigRevisionPhase.RollingBack, timedOut.NextState.Phase);
        Assert.Equal(1L, timedOut.NextState.RollbackTargetRevision);
        Assert.Contains(timedOut.Effects, static e => e is CancelLiveVerifyTimerEffect);
        Assert.Contains(timedOut.Effects, static e => e is SwapActiveSymlinkAtomicEffect { Revision: 1 });
        Assert.Contains(timedOut.Effects, static e => e is RequestEngineRestartEffect { OperationId: 2 });

        var completed = ConfigRevisionFsm.Step(timedOut.NextState, new RevisionRollbackCompleted(OperationId: 2), T0);
        Assert.True(completed.Accepted);
        Assert.Equal(ConfigRevisionPhase.RolledBack, completed.NextState.Phase);
        Assert.Equal(1L, completed.NextState.ActiveRevision);
    }

    [Fact]
    public void FirstInstallFailure_ReturnsToIdleWithActiveZeroAndStopsEngine()
    {
        var s = ConfigRevisionFsm.Step(
            ConfigRevisionState.Initial,
            new SubmitRevision(OperationId: 1, Revision: 1, ExpectedActiveRevision: 0, MihomoReleaseCatalog.Arm64ArchiveSha256Hex, RequiresRestart: true),
            T0).NextState;
        s = ConfigRevisionFsm.Step(s, new RevisionFilesWritten(OperationId: 1), T0).NextState;

        // Offline validation failure cleans up staging and returns to Idle without touching engine.
        var validationFailed = ConfigRevisionFsm.Step(s, new RevisionValidationFailed(OperationId: 1, Reason: "offline check failed"), T0);
        Assert.True(validationFailed.Accepted);
        Assert.Equal(ConfigRevisionPhase.Idle, validationFailed.NextState.Phase);
        Assert.Contains(validationFailed.Effects, static e => e is DeleteStagingDirEffect { Revision: 1 });
        Assert.Contains(validationFailed.Effects, static e => e is NotifyRevisionRejectedEffect { Revision: 1 });

        s = ConfigRevisionFsm.Step(s, new RevisionValidationPassed(OperationId: 1), T0).NextState;

        var applyFailed = ConfigRevisionFsm.Step(s, new RevisionApplyFailed(OperationId: 1, Reason: "engine failed to start"), T0);
        Assert.True(applyFailed.Accepted);
        Assert.Equal(ConfigRevisionPhase.Idle, applyFailed.NextState.Phase);
        Assert.Equal(0L, applyFailed.NextState.ActiveRevision);
        Assert.Equal(0L, applyFailed.NextState.PreviousGoodRevision);
        Assert.Contains(applyFailed.Effects, static e => e is RequestEngineStopEffect);
        Assert.Contains(applyFailed.Effects, static e => e is NotifyRevisionRejectedEffect { Revision: 1 });

        // Also test live-check failure on first install.
        var verifying = ConfigRevisionFsm.Step(s, new RevisionApplySucceeded(OperationId: 1), T0).NextState;
        var verifyFailed = ConfigRevisionFsm.Step(verifying, new RevisionLiveCheckFailed(OperationId: 1, Reason: "no live health"), T0);
        Assert.True(verifyFailed.Accepted);
        Assert.Equal(ConfigRevisionPhase.Idle, verifyFailed.NextState.Phase);
        Assert.Equal(0L, verifyFailed.NextState.ActiveRevision);
        Assert.Contains(verifyFailed.Effects, static e => e is CancelLiveVerifyTimerEffect);
        Assert.Contains(verifyFailed.Effects, static e => e is RequestEngineStopEffect);
        Assert.Contains(verifyFailed.Effects, static e => e is NotifyRevisionRejectedEffect { Revision: 1 });
    }

    [Fact]
    public void RollingBack_RollbackFailed_TransitionsToRollbackFailedAndNeverRolledBack()
    {
        var committed = new ConfigRevisionState(
            ConfigRevisionPhase.Committed,
            OperationId: 2,
            ActiveRevision: 2,
            PreviousGoodRevision: 1);

        var rb = ConfigRevisionFsm.Step(committed, new RevisionRollbackRequested(OperationId: 3), T0);
        Assert.True(rb.Accepted);
        Assert.Equal(ConfigRevisionPhase.RollingBack, rb.NextState.Phase);
        Assert.Equal(1L, rb.NextState.RollbackTargetRevision);

        var failed = ConfigRevisionFsm.Step(rb.NextState, new RevisionRollbackFailed(OperationId: 3, Reason: "rollback restart crashed"), T0);
        Assert.True(failed.Accepted);
        Assert.Equal(ConfigRevisionPhase.RollbackFailed, failed.NextState.Phase);
        Assert.NotEqual(ConfigRevisionPhase.RolledBack, failed.NextState.Phase);
        Assert.Contains(failed.Effects, static e => e is NotifyConfigEngineFaultedEffect { Reason: "rollback restart crashed" });
    }

    [Fact]
    public void EngineFaultedForRepair_EmitsRequestEngineRepairStartEffect()
    {
        var faulted = new ConfigRevisionState(
            ConfigRevisionPhase.RollbackFailed,
            OperationId: 4,
            ActiveRevision: 2,
            PreviousGoodRevision: 1);

        var s1 = ConfigRevisionFsm.Step(
            faulted,
            new SubmitRevision(
                OperationId: 5,
                Revision: 3,
                ExpectedActiveRevision: 2,
                MihomoReleaseCatalog.Arm64ArchiveSha256Hex,
                RequiresRestart: true,
                EngineFaultedForRepair: true),
            T0);
        Assert.True(s1.Accepted);
        var s2 = ConfigRevisionFsm.Step(s1.NextState, new RevisionFilesWritten(OperationId: 5), T0);
        var s3 = ConfigRevisionFsm.Step(s2.NextState, new RevisionValidationPassed(OperationId: 5), T0);

        Assert.True(s3.Accepted);
        Assert.Equal(ConfigRevisionPhase.Applying, s3.NextState.Phase);
        Assert.Contains(s3.Effects, static e => e is RequestEngineRepairStartEffect { Revision: 3, OperationId: 5 });
        Assert.DoesNotContain(s3.Effects, static e => e is RequestEngineRestartEffect);
        Assert.DoesNotContain(s3.Effects, static e => e is RequestEngineHotReloadEffect);
    }

    [Fact]
    public void CasMismatch_StaleRevision_StaleOperationId_InvalidDigest_AndBusyState_AreRejected()
    {
        var committed = new ConfigRevisionState(
            ConfigRevisionPhase.Committed,
            OperationId: 5,
            ActiveRevision: 5,
            PreviousGoodRevision: 4);

        // CAS ExpectedActiveRevision mismatch rejected.
        var casMismatch = ConfigRevisionFsm.Step(
            committed,
            new SubmitRevision(OperationId: 6, Revision: 6, ExpectedActiveRevision: 4, MihomoReleaseCatalog.Arm64ArchiveSha256Hex, RequiresRestart: false),
            T0);
        Assert.False(casMismatch.Accepted);

        // Non-monotonic revision rejected.
        var staleRev = ConfigRevisionFsm.Step(
            committed,
            new SubmitRevision(OperationId: 6, Revision: 5, ExpectedActiveRevision: 5, MihomoReleaseCatalog.Arm64ArchiveSha256Hex, RequiresRestart: false),
            T0);
        Assert.False(staleRev.Accepted);

        // Non-monotonic OperationId rejected.
        var staleOp = ConfigRevisionFsm.Step(
            committed,
            new SubmitRevision(OperationId: 5, Revision: 6, ExpectedActiveRevision: 5, MihomoReleaseCatalog.Arm64ArchiveSha256Hex, RequiresRestart: false),
            T0);
        Assert.False(staleOp.Accepted);

        // Malformed content digest rejected.
        var badDigest = ConfigRevisionFsm.Step(
            committed,
            new SubmitRevision(OperationId: 6, Revision: 6, ExpectedActiveRevision: 5, "not-a-valid-sha256", RequiresRestart: false),
            T0);
        Assert.False(badDigest.Accepted);

        // Concurrent submit while Validating rejected.
        var busy = new ConfigRevisionState(
            ConfigRevisionPhase.Validating,
            OperationId: 6,
            ActiveRevision: 5,
            PreviousGoodRevision: 4,
            InFlightRevision: 6);
        var concurrent = ConfigRevisionFsm.Step(
            busy,
            new SubmitRevision(OperationId: 7, Revision: 7, ExpectedActiveRevision: 5, MihomoReleaseCatalog.Arm64ArchiveSha256Hex, RequiresRestart: false),
            T0);
        Assert.False(concurrent.Accepted);
    }
}
