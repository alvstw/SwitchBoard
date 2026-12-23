using SwitchBoard.Installer.Fsm;
using SwitchBoard.Kernel.Fsm;
using static SwitchBoard.Installer.Fsm.InstallStepKind;

namespace SwitchBoard.Installer.Tests;

public sealed class InstallReconcileFsmTests
{
    private static readonly FsmClock Clock = new(new DateTimeOffset(2026, 10, 14, 0, 0, 0, TimeSpan.Zero), TimeSpan.FromSeconds(5));

    private static InstallStepKind[] Expected(InstallOperation operation) => operation switch
    {
        InstallOperation.Install =>
        [
            VerifySignedReleaseManifest, StageReleaseAndVerifyEngineBinary, ReconcileAccountsAndSocketDirs,
            ReconcileScopedTlsAndSystemTrust, BackupAndReconcileServiceJobs, VerifyRootAndDaemonTlsKey, PruneOldReleases,
        ],
        InstallOperation.Upgrade =>
        [
            VerifySignedReleaseManifest, StageReleaseAndVerifyEngineBinary, ValidateActiveConfigWithTargetEngine,
            ReconcileAccountsAndSocketDirs, ReconcileScopedTlsAndSystemTrust, BackupAndReconcileServiceJobs,
            VerifyRootAndDaemonTlsKey, PruneOldReleases,
        ],
        InstallOperation.Repair =>
        [
            ReconcileAccountsAndSocketDirs, ReconcileScopedTlsAndSystemTrust,
            BackupAndReconcileServiceJobs, VerifyRootAndDaemonTlsKey, PruneOldReleases,
        ],
        InstallOperation.Rollback => [RestoreSavedServiceJobsAndPreviousRelease, VerifyObservedPostState],
        InstallOperation.Uninstall =>
        [
            UnsealGuardAndRestoreSystemProxy, UnloadAndRemoveServiceJobs, RemoveRecordedScopedCaTrust,
            RemoveOwnedDirectoriesAndBinaries, ReportPreservedSharedResources,
        ],
        _ => throw new ArgumentOutOfRangeException(nameof(operation)),
    };

    // SECURITY INVARIANT: INV-FSM-TOTAL
    [Fact]
    public void EveryPhaseEventPairHasAnExplicitOutcomeForEveryOperation()
    {
        foreach (var operation in Enum.GetValues<InstallOperation>())
        {
            var initial = InstallState.Initial(operation, sandboxMode: true);
            var plan = Expected(operation);
            InstallEvent[] events =
            [
                new InspectionDone("diff"), new PlanApproved(), new InstallStepSucceeded(plan[0]),
                new InstallStepFailed(plan[0], "failure"), new InstallVerificationSucceeded(),
                new InstallVerificationFailed("timeout"), new InstallRollbackDone(), new InstallRollbackFailed("failure"),
            ];
            var eventTypes = typeof(InstallEvent).Assembly.GetTypes()
                .Where(type => !type.IsAbstract && type.IsSubclassOf(typeof(InstallEvent)));
            Assert.Equal(eventTypes.Select(type => type.Name).Order(), events.Select(evt => evt.GetType().Name).Order());

            foreach (var phase in Enum.GetValues<InstallPhase>())
            {
                var done = phase is InstallPhase.Verifying or InstallPhase.Complete or InstallPhase.RollingBack or InstallPhase.Failed;
                var state = initial with
                {
                    Phase = phase,
                    CurrentStepIndex = done ? plan.Length : 0,
                    CompletedSteps = done ? plan : [],
                };
                foreach (var evt in events)
                {
                    InstallPhase? expected = (phase, evt) switch
                    {
                        (InstallPhase.Inspecting, InspectionDone) => InstallPhase.Planned,
                        (InstallPhase.Planned, PlanApproved) => InstallPhase.ExecutingStep,
                        (InstallPhase.ExecutingStep, InstallStepSucceeded) => InstallPhase.ExecutingStep,
                        (InstallPhase.ExecutingStep, InstallStepFailed) => InstallPhase.RollingBack,
                        (InstallPhase.Verifying, InstallVerificationSucceeded) => InstallPhase.Complete,
                        (InstallPhase.Verifying, InstallVerificationFailed) => InstallPhase.RollingBack,
                        (InstallPhase.RollingBack, InstallRollbackDone or InstallRollbackFailed) => InstallPhase.Failed,
                        _ => null,
                    };
                    var result = InstallReconcileFsm.Step(state, evt, Clock);
                    Assert.Equal(InstallReconcileFsm.Name, result.Record.MachineName);
                    Assert.Equal(phase.ToString(), result.Record.FromState);
                    Assert.Equal(evt.GetType().Name, result.Record.EventName);
                    Assert.Equal((expected ?? phase).ToString(), result.Record.ToState);
                    Assert.Equal(Clock.UtcNow, result.Record.AtUtc);
                    if (expected is { } next)
                    {
                        Assert.True(result.Accepted);
                        Assert.Equal(next, result.NextState.Phase);
                        Assert.Single(result.Effects);
                    }
                    else
                    {
                        AssertRejected(state, result);
                    }
                }
            }
        }
    }

    // SECURITY INVARIANT: INV-FSM-MONOTONIC
    [Fact]
    public void OnlyMonotonicTimeAndMatchingOperationAndGenerationCanAdvanceThePlan()
    {
        var initial = InstallState.Initial(InstallOperation.Upgrade, operationId: 41, engineGeneration: 7);
        var inspected = InstallReconcileFsm.Step(initial, new InspectionDone("diff") { OperationId = 41, EngineGeneration = 7 }, Clock);
        Assert.True(inspected.Accepted);
        var state = inspected.NextState;
        Assert.Equal(Clock.MonotonicNow, state.LastMonotonic);
        var approval = new PlanApproved { OperationId = 41, EngineGeneration = 7 };
        AssertRejected(state, InstallReconcileFsm.Step(state, approval with { OperationId = 40 }, Clock));
        AssertRejected(state, InstallReconcileFsm.Step(state, approval with { EngineGeneration = 6 }, Clock));
        AssertRejected(state, InstallReconcileFsm.Step(state, approval, new(Clock.UtcNow.AddDays(1), TimeSpan.Zero)));
        var later = new FsmClock(Clock.UtcNow.AddDays(-1), Clock.MonotonicNow.Add(TimeSpan.FromTicks(1)));
        var result = InstallReconcileFsm.Step(state, approval, later);
        Assert.True(result.Accepted);
        Assert.Equal(later.MonotonicNow, result.NextState.LastMonotonic);
        Assert.Equal(41L, result.Record.OperationId);
        Assert.Equal(7L, result.Record.EngineGeneration);
    }

    [Fact]
    public void EveryPlanExecutesInOrderAndCompensatesOnlyItsCompletedPrefixOnFailure()
    {
        foreach (var operation in Enum.GetValues<InstallOperation>())
        {
            var expected = Expected(operation);
            var initial = InstallState.Initial(operation, sandboxMode: true);
            Assert.Equal(expected, initial.PlannedSteps);
            var inspected = InstallReconcileFsm.Step(initial, new InspectionDone("changes"), Clock);
            var summary = Assert.IsType<RenderPlanSummaryEffect>(Assert.Single(inspected.Effects));
            Assert.Equal(expected, summary.PlannedSteps);
            var result = InstallReconcileFsm.Step(inspected.NextState, new PlanApproved(), Clock);
            for (var index = 0; index < expected.Length; index++)
            {
                var state = result.NextState;
                var step = expected[index];
                Assert.Equal(step, state.CurrentStep);
                Assert.Equal(expected[..index], state.CompletedSteps);
                Assert.Equal(new ExecuteInstallStepEffect(step, true), Assert.Single(result.Effects));
                var wrong = expected[(index + 1) % expected.Length];
                AssertRejected(state, InstallReconcileFsm.Step(state, new InstallStepSucceeded(wrong), Clock));
                AssertRejected(state, InstallReconcileFsm.Step(state, new InstallStepFailed(wrong, "late"), Clock));
                AssertCompensation(state, new InstallStepFailed(step, "failure"), step.ToString(), "failure");
                result = InstallReconcileFsm.Step(state, new InstallStepSucceeded(step), Clock);
            }

            var verifying = result.NextState;
            Assert.Equal(InstallPhase.Verifying, verifying.Phase);
            Assert.Equal(expected, verifying.CompletedSteps);
            Assert.Null(verifying.CurrentStep);
            Assert.Equal(new VerifyInstallPostStateEffect(operation, true), Assert.Single(result.Effects));
            AssertCompensation(verifying, new InstallVerificationFailed("timeout"), "Verification", "timeout");
            AssertCompensation(verifying, new InstallVerificationFailed("wrong key"), "Verification", "wrong key");
            var complete = InstallReconcileFsm.Step(verifying, new InstallVerificationSucceeded(), Clock);
            Assert.Equal(InstallPhase.Complete, complete.NextState.Phase);
            Assert.Equal(new RecordInstallAuditEffect(operation, "Complete", true), Assert.Single(complete.Effects));
        }
    }

    [Fact]
    public void AChangedPlanOrForgedCompletedPrefixCannotSkipVerification()
    {
        var initial = InstallState.Initial(InstallOperation.Upgrade);
        var forged = initial with { Phase = InstallPhase.Planned, PlannedSteps = [PruneOldReleases] };
        AssertRejected(forged, InstallReconcileFsm.Step(forged, new PlanApproved(), Clock));
        var skipped = initial with { Phase = InstallPhase.Verifying, CurrentStepIndex = initial.PlannedSteps.Count };
        AssertRejected(skipped, InstallReconcileFsm.Step(skipped, new InstallVerificationSucceeded(), Clock));
    }

    private static void AssertCompensation(InstallState state, InstallEvent failure, string step, string error)
    {
        var result = InstallReconcileFsm.Step(state, failure, Clock);
        var rollback = result.NextState;
        Assert.Equal(InstallPhase.RollingBack, rollback.Phase);
        Assert.Equal(state.CompletedSteps.Count, rollback.CompensationStepIndex);
        var effect = Assert.IsType<CompensateInstallOperationEffect>(Assert.Single(result.Effects));
        Assert.Equal(state.Operation, effect.Operation);
        Assert.Equal(state.CompletedSteps, effect.CompletedSteps);
        Assert.Equal(step, effect.FailedStep);
        Assert.Equal(error, effect.Error);
        var restored = InstallReconcileFsm.Step(rollback, new InstallRollbackDone(), Clock);
        Assert.Equal(InstallPhase.Failed, restored.NextState.Phase);
        Assert.Equal(0, restored.NextState.CompensationStepIndex);
        Assert.Equal(rollback.FailureReason, restored.NextState.FailureReason);
        Assert.Equal(new RecordInstallAuditEffect(state.Operation, "RolledBackToFailed", true), Assert.Single(restored.Effects));
        var failed = InstallReconcileFsm.Step(rollback, new InstallRollbackFailed("cannot restore"), Clock);
        Assert.Equal(InstallPhase.Failed, failed.NextState.Phase);
        Assert.Contains("cannot restore", failed.NextState.FailureReason);
        Assert.Equal(new RecordInstallAuditEffect(state.Operation, "RollbackFailed", true), Assert.Single(failed.Effects));
    }

    private static void AssertRejected(InstallState original, TransitionResult<InstallState, InstallEffect> result)
    {
        Assert.False(result.Accepted);
        Assert.Same(original, result.NextState);
        Assert.Empty(result.Effects);
    }
}
