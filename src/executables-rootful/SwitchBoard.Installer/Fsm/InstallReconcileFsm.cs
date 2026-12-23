using SwitchBoard.Kernel.Fsm;

namespace SwitchBoard.Installer.Fsm;

public enum InstallOperation
{
    Install = 1,
    Upgrade = 2,
    Repair = 3,
    Rollback = 4,
    Uninstall = 5,
}

public enum InstallPhase
{
    Inspecting = 1,
    Planned = 2,
    ExecutingStep = 3,
    Verifying = 4,
    Complete = 5,
    RollingBack = 6,
    Failed = 7,
}

public enum InstallStepKind
{
    StageReleaseAndVerifyEngineBinary = 1,
    ReconcileAccountsAndSocketDirs = 2,
    ReconcileScopedTlsAndSystemTrust = 3,
    BackupAndReconcileServiceJobs = 4,
    VerifyRootAndDaemonTlsKey = 5,
    PruneOldReleases = 6,
    VerifySignedReleaseManifest = 7,
    ValidateActiveConfigWithTargetEngine = 8,
    UnsealGuardAndRestoreSystemProxy = 10,
    UnloadAndRemoveServiceJobs = 11,
    RemoveRecordedScopedCaTrust = 12,
    RemoveOwnedDirectoriesAndBinaries = 13,
    ReportPreservedSharedResources = 14,
    RestoreSavedServiceJobsAndPreviousRelease = 20,
    VerifyObservedPostState = 21,
}

public sealed record InstallState(
    InstallOperation Operation,
    bool SandboxMode,
    InstallPhase Phase,
    IReadOnlyList<InstallStepKind> PlannedSteps,
    int CurrentStepIndex,
    IReadOnlyList<InstallStepKind> CompletedSteps,
    int CompensationStepIndex = 0,
    string? FailureReason = null,
    long OperationId = 0,
    long EngineGeneration = 0,
    TimeSpan? LastMonotonic = null)
{
    public InstallStepKind? CurrentStep =>
        Phase == InstallPhase.ExecutingStep
        && CurrentStepIndex >= 0
        && CurrentStepIndex < PlannedSteps.Count
            ? PlannedSteps[CurrentStepIndex]
            : null;

    public static InstallState Initial(InstallOperation operation, bool sandboxMode = false,
        long operationId = 0, long engineGeneration = 0) =>
        new(
            operation,
            sandboxMode,
            InstallPhase.Inspecting,
            InstallReconcileFsm.PlannedStepsFor(operation),
            CurrentStepIndex: 0,
            CompletedSteps: [],
            OperationId: operationId,
            EngineGeneration: engineGeneration);
}

public abstract record InstallEvent
{
    public long OperationId { get; init; }
    public long EngineGeneration { get; init; }
}

public sealed record InspectionDone(string DiffSummary) : InstallEvent;
public sealed record PlanApproved : InstallEvent;
public sealed record InstallStepSucceeded(InstallStepKind Step) : InstallEvent;
public sealed record InstallStepFailed(InstallStepKind Step, string Error) : InstallEvent;
public sealed record InstallVerificationSucceeded : InstallEvent;
public sealed record InstallVerificationFailed(string Error) : InstallEvent;
public sealed record InstallRollbackDone : InstallEvent;
public sealed record InstallRollbackFailed(string Error) : InstallEvent;

public abstract record InstallEffect;

public sealed record RenderPlanSummaryEffect(
    InstallOperation Operation,
    IReadOnlyList<InstallStepKind> PlannedSteps,
    string DiffSummary,
    bool SandboxMode) : InstallEffect;
public sealed record ExecuteInstallStepEffect(InstallStepKind Step, bool SandboxMode) : InstallEffect;
public sealed record VerifyInstallPostStateEffect(InstallOperation Operation, bool SandboxMode) : InstallEffect;
public sealed record CompensateInstallOperationEffect(
    InstallOperation Operation,
    IReadOnlyList<InstallStepKind> CompletedSteps,
    string FailedStep,
    string Error,
    bool SandboxMode) : InstallEffect;
public sealed record RecordInstallAuditEffect(InstallOperation Operation, string Outcome, bool SandboxMode) : InstallEffect;

/// <summary>
/// Pure total FSM owning idempotent <c>install</c>, <c>upgrade</c>, <c>repair</c>, <c>rollback</c>, and <c>uninstall</c>
/// with distinct ordered step plans and explicit compensation per operation.
/// </summary>
public static class InstallReconcileFsm
{
    public const string Name = "InstallReconcileFsm";

    private static readonly IReadOnlyList<InstallStepKind> InstallPlan =
    [
        InstallStepKind.VerifySignedReleaseManifest,
        InstallStepKind.StageReleaseAndVerifyEngineBinary,
        InstallStepKind.ReconcileAccountsAndSocketDirs,
        InstallStepKind.ReconcileScopedTlsAndSystemTrust,
        InstallStepKind.BackupAndReconcileServiceJobs,
        InstallStepKind.VerifyRootAndDaemonTlsKey,
        InstallStepKind.PruneOldReleases,
    ];

    private static readonly IReadOnlyList<InstallStepKind> UpgradePlan =
    [
        InstallStepKind.VerifySignedReleaseManifest,
        InstallStepKind.StageReleaseAndVerifyEngineBinary,
        InstallStepKind.ValidateActiveConfigWithTargetEngine,
        InstallStepKind.ReconcileAccountsAndSocketDirs,
        InstallStepKind.ReconcileScopedTlsAndSystemTrust,
        InstallStepKind.BackupAndReconcileServiceJobs,
        InstallStepKind.VerifyRootAndDaemonTlsKey,
        InstallStepKind.PruneOldReleases,
    ];

    private static readonly IReadOnlyList<InstallStepKind> UninstallPlan =
    [
        InstallStepKind.UnsealGuardAndRestoreSystemProxy,
        InstallStepKind.UnloadAndRemoveServiceJobs,
        InstallStepKind.RemoveRecordedScopedCaTrust,
        InstallStepKind.RemoveOwnedDirectoriesAndBinaries,
        InstallStepKind.ReportPreservedSharedResources,
    ];

    private static readonly IReadOnlyList<InstallStepKind> RepairPlan =
    [
        InstallStepKind.ReconcileAccountsAndSocketDirs,
        InstallStepKind.ReconcileScopedTlsAndSystemTrust,
        InstallStepKind.BackupAndReconcileServiceJobs,
        InstallStepKind.VerifyRootAndDaemonTlsKey,
        InstallStepKind.PruneOldReleases,
    ];

    private static readonly IReadOnlyList<InstallStepKind> RollbackPlan =
    [
        InstallStepKind.RestoreSavedServiceJobsAndPreviousRelease,
        InstallStepKind.VerifyObservedPostState,
    ];

    public static IReadOnlyList<InstallStepKind> PlannedStepsFor(InstallOperation operation) => operation switch
    {
        InstallOperation.Install => InstallPlan,
        InstallOperation.Upgrade => UpgradePlan,
        InstallOperation.Uninstall => UninstallPlan,
        InstallOperation.Repair => RepairPlan,
        InstallOperation.Rollback => RollbackPlan,
        _ => [],
    };

    // SECURITY INVARIANT: INV-FSM-TOTAL
    public static TransitionResult<InstallState, InstallEffect> Step(
        InstallState state,
        InstallEvent evt,
        FsmClock clock)
    {
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(evt);

        var eventName = evt.GetType().Name;
        var fromName = state.Phase.ToString();

        // SECURITY INVARIANT: INV-FSM-MONOTONIC, INV-FSM-TOTAL
        // Wall time is telemetry only. A callback cannot complete another operation or an earlier generation.
        if (evt.OperationId != state.OperationId || evt.EngineGeneration != state.EngineGeneration ||
            state.LastMonotonic > clock.MonotonicNow || !Enum.IsDefined(state.Operation) ||
            !state.PlannedSteps.SequenceEqual(PlannedStepsFor(state.Operation)) ||
            state.CurrentStepIndex < 0 || state.CurrentStepIndex > state.PlannedSteps.Count ||
            state.Phase is (InstallPhase.Inspecting or InstallPhase.Planned) && state.CurrentStepIndex != 0 ||
            state.Phase == InstallPhase.Verifying && state.CurrentStepIndex != state.PlannedSteps.Count ||
            !state.CompletedSteps.SequenceEqual(state.PlannedSteps.Take(state.CurrentStepIndex)))
        {
            return TransitionResult<InstallState, InstallEffect>.Reject(Name, fromName, eventName, state, clock,
                state.OperationId, state.EngineGeneration, "Stale callback or invalid installation state.");
        }

        return (state.Phase, evt) switch
        {
            (InstallPhase.Inspecting, InspectionDone done) => Accept(
                state with { Phase = InstallPhase.Planned },
                fromName,
                eventName,
                clock,
                [new RenderPlanSummaryEffect(state.Operation, state.PlannedSteps, done.DiffSummary, state.SandboxMode)]),

            (InstallPhase.Planned, PlanApproved) when state.PlannedSteps.Count > 0 => Accept(
                state with
                {
                    Phase = InstallPhase.ExecutingStep,
                    CurrentStepIndex = 0,
                },
                fromName,
                eventName,
                clock,
                [new ExecuteInstallStepEffect(state.PlannedSteps[0], state.SandboxMode)]),

            (InstallPhase.Planned, PlanApproved) => Accept(
                state with { Phase = InstallPhase.Verifying },
                fromName,
                eventName,
                clock,
                [new VerifyInstallPostStateEffect(state.Operation, state.SandboxMode)]),

            (InstallPhase.ExecutingStep, InstallStepSucceeded succeeded)
                when state.CurrentStep is { } expected && succeeded.Step == expected =>
                HandleStepSucceeded(state, succeeded.Step, fromName, eventName, clock),

            (InstallPhase.ExecutingStep, InstallStepFailed failed)
                when state.CurrentStep is { } expected && failed.Step == expected => Accept(
                state with
                {
                    Phase = InstallPhase.RollingBack,
                    CompensationStepIndex = state.CompletedSteps.Count,
                    FailureReason = $"{failed.Step}: {failed.Error}",
                },
                fromName,
                eventName,
                clock,
                [
                    new CompensateInstallOperationEffect(
                        state.Operation,
                        state.CompletedSteps,
                        failed.Step.ToString(),
                        failed.Error,
                        state.SandboxMode),
                ]),

            (InstallPhase.Verifying, InstallVerificationSucceeded) => Accept(
                state with { Phase = InstallPhase.Complete },
                fromName,
                eventName,
                clock,
                [new RecordInstallAuditEffect(state.Operation, "Complete", state.SandboxMode)]),

            (InstallPhase.Verifying, InstallVerificationFailed failed) => Accept(
                state with
                {
                    Phase = InstallPhase.RollingBack,
                    CompensationStepIndex = state.CompletedSteps.Count,
                    FailureReason = $"Verification: {failed.Error}",
                },
                fromName,
                eventName,
                clock,
                [
                    new CompensateInstallOperationEffect(
                        state.Operation,
                        state.CompletedSteps,
                        "Verification",
                        failed.Error,
                        state.SandboxMode),
                ]),

            (InstallPhase.RollingBack, InstallRollbackDone) => Accept(
                state with
                {
                    Phase = InstallPhase.Failed,
                    CompensationStepIndex = 0,
                },
                fromName,
                eventName,
                clock,
                [new RecordInstallAuditEffect(state.Operation, "RolledBackToFailed", state.SandboxMode)]),

            (InstallPhase.RollingBack, InstallRollbackFailed failed) => Accept(
                state with
                {
                    Phase = InstallPhase.Failed,
                    CompensationStepIndex = 0,
                    FailureReason = string.IsNullOrEmpty(state.FailureReason)
                        ? $"Rollback failed: {failed.Error}"
                        : $"{state.FailureReason}; rollback failed: {failed.Error}",
                },
                fromName,
                eventName,
                clock,
                [new RecordInstallAuditEffect(state.Operation, "RollbackFailed", state.SandboxMode)]),

            _ => TransitionResult<InstallState, InstallEffect>.Reject(
                Name,
                fromName,
                eventName,
                state,
                clock,
                state.OperationId,
                state.EngineGeneration,
                detail: $"Event {eventName} is not valid in phase {fromName}."),
        };
    }

    private static TransitionResult<InstallState, InstallEffect> HandleStepSucceeded(
        InstallState state,
        InstallStepKind completedStep,
        string fromName,
        string eventName,
        FsmClock clock)
    {
        IReadOnlyList<InstallStepKind> completed = [.. state.CompletedSteps, completedStep];
        var nextIndex = state.CurrentStepIndex + 1;

        if (nextIndex < state.PlannedSteps.Count)
        {
            return Accept(
                state with
                {
                    Phase = InstallPhase.ExecutingStep,
                    CurrentStepIndex = nextIndex,
                    CompletedSteps = completed,
                },
                fromName,
                eventName,
                clock,
                [new ExecuteInstallStepEffect(state.PlannedSteps[nextIndex], state.SandboxMode)]);
        }

        return Accept(
            state with
            {
                Phase = InstallPhase.Verifying,
                CurrentStepIndex = nextIndex,
                CompletedSteps = completed,
            },
            fromName,
            eventName,
            clock,
            [new VerifyInstallPostStateEffect(state.Operation, state.SandboxMode)]);
    }

    private static TransitionResult<InstallState, InstallEffect> Accept(
        InstallState next,
        string fromName,
        string eventName,
        FsmClock clock,
        IReadOnlyList<InstallEffect> effects) =>
        TransitionResult<InstallState, InstallEffect>.Accept(
            Name,
            fromName,
            eventName,
            next.Phase.ToString(),
            next with { LastMonotonic = clock.MonotonicNow },
            effects,
            clock,
            next.OperationId,
            next.EngineGeneration);
}
