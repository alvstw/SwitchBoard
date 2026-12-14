using SwitchBoard.Kernel;
using SwitchBoard.Platform.Abstractions;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Domain.Audit;
using SwitchBoard.Platform.Internal.Audit;

namespace SwitchBoard.Platform.Application.Audit;

/// <summary>One recorder per local trail, shared by every audited handler and FSM security event.</summary>
public sealed class AuditRecorder(IControlAuditRepository repository, IAuditAnchorPort anchor, TimeProvider clock)
    : ISystemAuditRecorder
{
    private const int MaxCatchUpEntriesPerCall = 10_000;
    private readonly SemaphoreSlim _writer = new(1, 1);
    private volatile bool _hasAnchorGap;

    internal IControlAuditRepository Repository { get; } = repository;
    internal IAuditAnchorPort Anchor { get; } = anchor;
    internal TimeProvider Clock { get; } = clock;
    public bool HasAnchorGap => _hasAnchorGap;

    /// <summary>Failure means the local write failed. A successful false means only the local trail advanced.</summary>
    public ValueTask<Result<bool>> RecordAsync(
        IAuditedCommand command, Error? failure, CancellationToken cancellationToken = default) =>
        AppendAndAnchorAsync(
            AuditText(command.Context.Actor.Identifier, AuditLimits.MaxActorLength),
            command.ActionKind,
            AuditText(command.Target, AuditLimits.MaxTargetLength),
            failure is null,
            failure is null ? null : $"{failure.Code}: Control action failed.",
            cancellationToken);

    public ValueTask<Result<bool>> RecordSystemEventAsync(
        ControlActionKind actionKind,
        string target,
        bool succeeded,
        string? detail = null,
        CancellationToken cancellationToken = default) =>
        AppendAndAnchorAsync(
            "system:daemon",
            actionKind,
            AuditText(target, AuditLimits.MaxTargetLength),
            succeeded,
            detail is null ? null : AuditText(detail, AuditLimits.MaxDetailLength),
            cancellationToken);

    private async ValueTask<Result<bool>> AppendAndAnchorAsync(
        string actor,
        ControlActionKind actionKind,
        string target,
        bool succeeded,
        string? detail,
        CancellationToken cancellationToken)
    {
        // SECURITY INVARIANT: PRES-AUDIT-CHAIN
        // Keep the commitment in the same order as durable appends, even across asynchronous calls.
        await _writer.WaitAsync(cancellationToken);
        try
        {
            var stateBefore = await Repository.GetStateAsync(cancellationToken);
            if (stateBefore.IsFailure)
            {
                return stateBefore.Error;
            }

            // Initialize the anchored watermark at genesis (0) before appending so the 2x retention pin is always active.
            if (stateBefore.Value.LastAnchoredSequence is null)
            {
                var init = await Repository.RecordAnchoredSequenceAsync(0, cancellationToken);
                if (init.IsFailure)
                {
                    return init.Error;
                }
            }

            var tip = (stateBefore.Value.TipSequence, stateBefore.Value.TipDigest);
            if (tip.TipSequence == long.MaxValue)
            {
                return new UnavailableError("The audit sequence is exhausted.");
            }

            // SECURITY INVARIANT: INV-SECRETS-ISOLATED
            // Error text and request payloads may contain credentials. Use only the typed category.
            var entry = ControlAuditEntry.Record(
                tip.TipSequence + 1, actor, actionKind, target, succeeded, tip.TipDigest, Clock, detail);
            if (entry.IsFailure)
            {
                return entry.Error;
            }

            var saved = await Repository.AppendAsync(entry.Value, cancellationToken);
            if (saved.IsFailure)
            {
                return saved.Error;
            }

            var stateAfter = await Repository.GetStateAsync(cancellationToken);
            if (stateAfter.IsSuccess
                && stateAfter.Value.LastDroppedSequence is { } dropped
                && stateAfter.Value.LastAnchoredSequence is { } anchored
                && anchored < dropped)
            {
                _hasAnchorGap = true;
            }

            // A failed commitment leaves the local evidence intact. The bus reports degradation.
            var row = entry.Value;
            try
            {
                var advanced = await Anchor.AdvanceTipAsync(row.Sequence, row.PreviousDigest.Value,
                    row.EntryDigest.Value, cancellationToken);
                if (advanced.IsSuccess)
                {
                    _hasAnchorGap = false;
                    await Repository.RecordAnchoredSequenceAsync(row.Sequence, cancellationToken);
                    return true;
                }

                // SECURITY INVARIANT: INV-ROOT-ANCHORS
                // If Root lagged behind the local trail across a transient outage, replay missed entries strictly in sequence.
                if (advanced.Error.Code == ErrorCode.Conflict)
                {
                    return await CatchUpAnchorLockedAsync(row.Sequence, cancellationToken);
                }

                // Pin retention at genesis (0) if no prior anchored watermark was recorded yet so rows survive outages.
                await Repository.RecordAnchoredSequenceAsync(0, cancellationToken);
                return false;
            }
            catch (Exception ex) when (ex is IOException or TimeoutException or OperationCanceledException)
            {
                await Repository.RecordAnchoredSequenceAsync(0, CancellationToken.None);
                return false;
            }
        }
        finally
        {
            _writer.Release();
        }
    }

    private async ValueTask<bool> CatchUpAnchorLockedAsync(long targetSequence, CancellationToken cancellationToken)
    {
        var anchorTip = await Anchor.ReadTipAsync(cancellationToken);
        if (anchorTip.IsFailure)
        {
            await Repository.RecordAnchoredSequenceAsync(0, cancellationToken);
            return false;
        }

        var cursor = anchorTip.Value?.Sequence ?? 0;
        await Repository.RecordAnchoredSequenceAsync(cursor, cancellationToken);
        if (cursor >= targetSequence)
        {
            return false;
        }

        var replayed = 0;
        while (cursor < targetSequence && replayed < MaxCatchUpEntriesPerCall)
        {
            var batchLimit = (int)Math.Min(500, Math.Min(targetSequence - cursor, MaxCatchUpEntriesPerCall - replayed));
            var page = await Repository.QueryAsync(cursor, batchLimit, cancellationToken);
            if (page.IsFailure || page.Value.Count == 0)
            {
                return false;
            }

            foreach (var missed in page.Value)
            {
                if (missed.Sequence != cursor + 1)
                {
                    // Prolonged outage exceeded the 2x unanchored retention safety cap; surface explicit anchor gap.
                    _hasAnchorGap = true;
                    return false;
                }

                var step = await Anchor.AdvanceTipAsync(
                    missed.Sequence, missed.PreviousDigest.Value, missed.EntryDigest.Value, cancellationToken);
                if (step.IsFailure)
                {
                    return false;
                }

                cursor = missed.Sequence;
                replayed++;
            }

            await Repository.RecordAnchoredSequenceAsync(cursor, cancellationToken);
        }

        if (cursor == targetSequence)
        {
            _hasAnchorGap = false;
            return true;
        }

        return false;
    }

    private static string AuditText(string value, int limit) =>
        string.IsNullOrWhiteSpace(value) || value.Length > limit || value.Any(char.IsControl) ||
        value.Contains("sb_", StringComparison.Ordinal)
            ? "[redacted]"
            : value;
}
