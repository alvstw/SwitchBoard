using SwitchBoard.Kernel;
using SwitchBoard.Platform.Abstractions;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Domain.Audit;
using SwitchBoard.Platform.Internal.Audit;

namespace SwitchBoard.Platform.Application.Audit;

/// <summary>One recorder per local trail, shared by every audited handler.</summary>
public sealed class AuditRecorder(IControlAuditRepository repository, IAuditAnchorPort anchor, TimeProvider clock)
{
    private readonly SemaphoreSlim _writer = new(1, 1);

    internal IControlAuditRepository Repository { get; } = repository;
    internal IAuditAnchorPort Anchor { get; } = anchor;
    internal TimeProvider Clock { get; } = clock;

    /// <summary>Failure means the local write failed. A successful false means only the local trail advanced.</summary>
    public async ValueTask<Result<bool>> RecordAsync(
        IAuditedCommand command, Error? failure, CancellationToken cancellationToken = default)
    {
        // SECURITY INVARIANT: PRES-AUDIT-CHAIN
        // Keep the commitment in the same order as durable appends, even across asynchronous calls.
        await _writer.WaitAsync(cancellationToken);
        try
        {
            var tip = await Repository.GetTipAsync(cancellationToken);
            if (tip.IsFailure)
            {
                return tip.Error;
            }

            if (tip.Value.Sequence == long.MaxValue)
            {
                return new UnavailableError("The audit sequence is exhausted.");
            }

            // SECURITY INVARIANT: INV-SECRETS-ISOLATED
            // Error text and request payloads may contain credentials. Use only the typed category.
            var entry = ControlAuditEntry.Record(tip.Value.Sequence + 1,
                AuditText(command.Context.Actor.Identifier, AuditLimits.MaxActorLength), command.ActionKind,
                AuditText(command.Target, AuditLimits.MaxTargetLength), failure is null, tip.Value.Digest, Clock,
                failure is null ? null : $"{failure.Code}: Control action failed.");
            if (entry.IsFailure)
            {
                return entry.Error;
            }

            var saved = await Repository.AppendAsync(entry.Value, cancellationToken);
            if (saved.IsFailure)
            {
                return saved.Error;
            }

            // A failed commitment leaves the local evidence intact. The bus reports degradation.
            var row = entry.Value;
            try
            {
                var advanced = await Anchor.AdvanceTipAsync(row.Sequence, row.PreviousDigest.Value,
                    row.EntryDigest.Value, cancellationToken);
                return advanced.IsSuccess;
            }
            catch (Exception ex) when (ex is IOException or TimeoutException or OperationCanceledException)
            {
                return false;
            }
        }
        finally
        {
            _writer.Release();
        }
    }

    private static string AuditText(string value, int limit) =>
        string.IsNullOrWhiteSpace(value) || value.Length > limit || value.Any(char.IsControl) ||
        value.Contains("sb_", StringComparison.Ordinal)
            ? "[redacted]"
            : value;
}
