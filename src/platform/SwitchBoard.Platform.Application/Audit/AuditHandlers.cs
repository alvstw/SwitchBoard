using SwitchBoard.Kernel;
using SwitchBoard.Kernel.Fsm;
using SwitchBoard.Platform.Abstractions;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Domain.Audit;
using SwitchBoard.Platform.Internal.Audit;

namespace SwitchBoard.Platform.Application.Audit;

public sealed class AuditHandlers(
    IControlAuditRepository repository,
    IAuditAnchorPort anchor,
    IFsmTransitionStore transitions)
{
    public async ValueTask<Result<AuditQueryResultDto>> QueryAsync(
        QueryAuditLogQuery query, CancellationToken cancellationToken = default)
    {
        var entries = await repository.QueryAsync(query.AfterSequence, query.Limit, cancellationToken);
        if (entries.IsFailure)
        {
            return entries.Error;
        }

        var snapshot = await repository.GetStateAsync(cancellationToken);
        if (snapshot.IsFailure)
        {
            return snapshot.Error;
        }

        var state = snapshot.Value;
        var root = await ReadAnchorAsync(cancellationToken);
        var tip = root.IsSuccess ? root.Value : null;
        return new AuditQueryResultDto(entries.Value.Select(ToDto).ToArray(), state.TipSequence, state.TipDigest.Value,
            state.DroppedWithinFloorCount, state.LastDroppedSequence, state.LastDroppedDigest?.Value,
            tip?.Sequence, tip?.DigestHex, root.IsSuccess);
    }

    public async ValueTask<Result<AuditVerificationResultDto>> VerifyAsync(
        VerifyAuditChainCommand command, CancellationToken cancellationToken = default)
    {
        var snapshot = await repository.GetStateAsync(cancellationToken);
        if (snapshot.IsFailure)
        {
            return snapshot.Error;
        }

        // SECURITY INVARIANT: PRES-AUDIT-CHAIN
        // A trimmed prefix has exactly one permitted successor. Keep only the last verified link.
        var state = snapshot.Value;
        var sequence = state.LastDroppedSequence ?? 0;
        var digest = state.LastDroppedDigest ?? AuditDigest.Genesis;
        long verified = 0;
        string? failure = null;
        if (state.LastDroppedSequence.HasValue != (state.LastDroppedDigest is not null) ||
            state.LastDroppedSequence is < 1 || sequence > state.TipSequence)
        {
            failure = "Invalid audit retention boundary.";
        }
        else
        {
            await foreach (var result in repository.StreamOrderedAsync(cancellationToken))
            {
                if (result.IsFailure)
                {
                    return result.Error;
                }

                var row = result.Value;
                if (sequence == long.MaxValue || row.Sequence != sequence + 1)
                {
                    failure = $"Audit sequence discontinuity after {sequence}.";
                    break;
                }

                if (row.PreviousDigest != digest)
                {
                    failure = $"Previous digest mismatch at sequence {row.Sequence}.";
                    break;
                }

                if (!row.VerifyDigest())
                {
                    failure = $"Entry digest mismatch at sequence {row.Sequence}.";
                    break;
                }

                sequence = row.Sequence;
                digest = row.EntryDigest;
                verified++;
            }

            if (failure is null && (sequence != state.TipSequence || digest != state.TipDigest))
            {
                failure = "The retained audit chain does not reach the stored tip.";
            }
        }

        var root = await ReadAnchorAsync(cancellationToken);
        var anchorGap = state.LastDroppedSequence is { } dropped
            && ((root.IsSuccess && (root.Value is null || root.Value.Value.Sequence < dropped))
                || (root.IsFailure && state.LastAnchoredSequence is { } anchored && anchored < dropped));
        var matched = failure is null && !anchorGap && root.IsSuccess && root.Value is { } tip &&
            tip.Sequence == sequence && tip.DigestHex == digest.Value;
        var chainValid = failure is null;
        if (!matched)
        {
            // The snapshot, stream and commitment are separate reads. A concurrent append or trim
            // can change the expected endpoints without corrupting any retained link.
            var current = await repository.GetStateAsync(cancellationToken);
            if (current.IsFailure)
            {
                return current.Error;
            }

            if (current.Value != state)
            {
                return new ConflictError("The audit trail changed during verification. Verify it again.");
            }

            failure ??= anchorGap
                ? $"AuditAnchorGap: Root audit anchor trails trimmed retention boundary ({state.LastDroppedSequence}); operator re-anchoring is required."
                : root.IsFailure ? "Root audit anchor unavailable."
                : root.Value is null ? "Root audit anchor missing." : "Root audit anchor mismatch.";
        }

        return new AuditVerificationResultDto(chainValid, matched, root.IsSuccess, verified,
            state.TipSequence, state.TipDigest.Value, state.DroppedWithinFloorCount, failure, anchorGap);
    }

    public ValueTask<Result<IReadOnlyList<FsmTransitionRecord>>> QueryFsmTransitionsAsync(
        QueryFsmTransitionsQuery query, CancellationToken cancellationToken = default) =>
        transitions.QueryRecentAsync(query.MachineName, query.Limit, query.ChangesOnly, cancellationToken);

    private async ValueTask<Result<(long Sequence, string DigestHex)?>> ReadAnchorAsync(CancellationToken cancellationToken)
    {
        try
        {
            return await anchor.ReadTipAsync(cancellationToken);
        }
        catch (Exception ex) when (ex is IOException or TimeoutException ||
            ex is OperationCanceledException && !cancellationToken.IsCancellationRequested)
        {
            return new UnavailableError("Root audit anchor unavailable.");
        }
    }

    private static ControlAuditEntryDto ToDto(ControlAuditEntry row) =>
        new(row.Id.Value, row.Sequence, row.OccurredAtUtc, row.Actor, row.ActionKind, row.Target, row.Succeeded,
            row.PreviousDigest.Value, row.EntryDigest.Value, row.Detail);
}
