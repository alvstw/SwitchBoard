using SwitchBoard.Kernel;
using SwitchBoard.Machine.Domain.Tampering;
using SwitchBoard.Machine.Internal.Tampering;
using SwitchBoard.Network.Internal.Engine;

namespace SwitchBoard.Composition;

internal sealed class RootBaselineAnchorBridge(IRootSupervisorGateway supervisor) : IBaselineAnchorGateway
{
    ValueTask<Result<Fingerprint?>> IBaselineAnchorGateway.ReadPinnedDigestAsync(CancellationToken cancellationToken) =>
        ReadAsync(cancellationToken);

    private async ValueTask<Result<Fingerprint?>> ReadAsync(CancellationToken cancellationToken)
    {
        var result = await supervisor.ReadBaselineDigestAnchorAsync(cancellationToken);
        if (result.IsFailure) return result.Error;
        if (result.Value is null) return Result.Success<Fingerprint?>(null);

        return Fingerprint.Create(result.Value).Map<Fingerprint?>(static digest => digest);
    }

    async ValueTask<RootAnchorStatus> IBaselineAnchorGateway.VerifyAsync(
        MachineBaseline baseline, CancellationToken cancellationToken)
    {
        if (baseline.NotUnderstood > 0) return RootAnchorStatus.BaselineInvalid;

        var pinned = await ReadAsync(cancellationToken);
        if (pinned.IsFailure) return RootAnchorStatus.Unavailable;

        // The Machine host distinguishes NoBaseline from AnchorMissing by the presence of approved sets.
        if (pinned.Value is null) return RootAnchorStatus.Missing;
        return baseline.Sets.Count > 0 && baseline.ComputeAnchorDigest() == pinned.Value
            ? RootAnchorStatus.Matches
            : RootAnchorStatus.Mismatch;
    }

    // SECURITY INVARIANT: INV-ROOT-ANCHORS
    // Only a local operator can pin a baseline over local.sock. The daemon has no such request.
    ValueTask<UnitResult> IBaselineAnchorGateway.PinAsync(Fingerprint anchorDigest, CancellationToken cancellationToken) =>
        ValueTask.FromResult<UnitResult>(new SecurityViolationError("Only a local operator may pin a baseline."));
}
