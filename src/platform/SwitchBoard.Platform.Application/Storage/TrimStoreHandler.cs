using CSharpFunctionalExtensions;
using Microsoft.Extensions.Logging;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Platform.Abstractions.Storage;
using SwitchBoard.Platform.Domain.Access;
using SwitchBoard.Platform.Domain.Audit;
using SwitchBoard.Platform.Internal.Access;
using SwitchBoard.Platform.Internal.Audit;

namespace SwitchBoard.Platform.Application.Storage;

public static class TrimStoreHandler
{
    /// <summary>
    /// Trims the audit trail and removes dead access tokens, each as its retention decides, and then has the
    /// store's journal cut back if anything was removed. A day on which everything is within its limits costs
    /// two readings of the store, and writes nothing: not a row, not a line in the log.
    /// </summary>
    public static async Task<Result<StoreTrimSummary, Error>> Handle(
        TrimStore command,
        AuditRetention auditRetention,
        DeadTokenRetention deadTokenRetention,
        IControlAuditRepository audit,
        IAccessTokenRepository tokens,
        IStoreJournal journal,
        TimeProvider timeProvider,
        ILogger logger,
        CancellationToken cancellation)
    {
        var now = timeProvider.GetUtcNow();

        // A store that refuses the first step is not asked for the second: what holds one holds the other.
        var dropped = await audit.TrimAsync(auditRetention, now, cancellation);
        if (!dropped.TryGetValue(out var entriesDropped, out var auditRefused))
        {
            return auditRefused;
        }

        // Once something has gone, what is left of the trim is finished whatever the caller does: what was
        // removed is said, and the journal is cut back.
        var removed = await tokens.RemoveDeadAsync(deadTokenRetention, now, entriesDropped > 0 ? CancellationToken.None : cancellation);
        var tokensRemoved = removed.IsSuccess ? removed.Value : 0;

        if (entriesDropped == 0 && tokensRemoved == 0)
        {
            return removed.IsSuccess ? StoreTrimSummary.Nothing : removed.Error;
        }

        // The rows that went are still in the journal, which keeps the size of the largest piece of work it
        // carried. A journal that is in use at this moment is left for the next trim that removes something.
        var cutBack = await journal.CheckpointAsync(CancellationToken.None);

        logger.LogInformation(
            "The store was trimmed. {AuditEntriesDropped} audit entries were dropped, being older than {AuditDays} days or beyond the newest {AuditEntries}; {AccessTokensRemoved} access tokens were removed, having been dead for more than {DeadTokenDays} days. {Journal}",
            entriesDropped,
            auditRetention.Period.TotalDays,
            auditRetention.Cap,
            tokensRemoved,
            deadTokenRetention.Period.TotalDays,
            cutBack.IsSuccess ? "The store's journal was cut back." : cutBack.Error.Message);

        return removed.IsSuccess ? new StoreTrimSummary(entriesDropped, tokensRemoved, cutBack.IsSuccess) : removed.Error;
    }
}
