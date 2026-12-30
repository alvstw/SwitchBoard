using SwitchBoard.Kernel;
using SwitchBoard.Machine.Abstractions;
using SwitchBoard.Machine.Application.Tampering;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Platform.Contracts.Access;

namespace SwitchBoard.Machine.Application.Posture;

public sealed class MachineHandlers(MachinePostureHost posture, MachineTamperingHost tampering) : IMachineReadinessQuery
{
    public ValueTask<Result<MachinePostureDto>> GetPostureAsync(
        GetMachinePostureQuery query, CancellationToken cancellationToken = default) =>
        posture.GetPostureAsync(query.CallerPermission, cancellationToken);

    public ValueTask<Result<MachinePostureDto>> ScanPostureAsync(
        ScanMachinePostureCommand command, CancellationToken cancellationToken = default) =>
        posture.ScanNowAsync(command.CallerPermission, cancellationToken);

    public ValueTask<Result<MachineTamperingDto>> GetTamperingAsync(
        GetMachineTamperingQuery query, CancellationToken cancellationToken = default) =>
        tampering.GetTamperingAsync(cancellationToken);

    public ValueTask<Result<WatchedSetMembersDto>> GetWatchedSetMembersAsync(
        GetWatchedSetMembersQuery query, CancellationToken cancellationToken = default) =>
        tampering.GetWatchedSetMembersAsync(query, cancellationToken);

    public ValueTask<Result<MachineTamperingDto>> ScanTamperingAsync(
        ScanMachineTamperingCommand command, CancellationToken cancellationToken = default) =>
        tampering.ScanNowAsync(cancellationToken);

    public ValueTask<Result<PreparedBaselineApprovalDto>> PrepareApprovalAsync(
        PrepareMachineTamperingApprovalCommand command, CancellationToken cancellationToken = default) =>
        tampering.PrepareApprovalAsync(command, cancellationToken);

    public async ValueTask<Result<MachineReadinessSummary>> GetReadinessAsync(CancellationToken cancellationToken = default)
    {
        var assessment = await posture.GetPostureAsync(AccessPermission.Observe, cancellationToken);
        if (assessment.IsFailure)
        {
            return assessment.Error;
        }

        var watch = await tampering.GetTamperingAsync(cancellationToken);
        if (watch.IsFailure)
        {
            return watch.Error;
        }

        var current = assessment.Value;
        var worst = current switch
        {
            { ExposedCount: > 0 } => ReadingStanding.Exposed,
            { NotReadCount: > 0 } => ReadingStanding.NotRead,
            { UnverifiedCount: > 0 } => ReadingStanding.Unverified,
            { Phase: "Incomplete" } => ReadingStanding.NotRead,
            { ProtectedCount: > 0 } => ReadingStanding.Protected,
            _ => ReadingStanding.NotJudged,
        };

        return new MachineReadinessSummary(current.LastScanAtUtc, current.ProtectedCount, current.ExposedCount,
            current.NotReadCount + current.UnverifiedCount, watch.Value.LastScanAtUtc,
            watch.Value.Sets.ToDictionary(static set => set.Set, static set => set.State), worst);
    }
}
