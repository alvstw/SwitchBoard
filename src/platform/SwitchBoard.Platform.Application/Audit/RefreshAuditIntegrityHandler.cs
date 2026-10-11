using CSharpFunctionalExtensions;
using Microsoft.Extensions.Logging;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Domain.Audit;
using SwitchBoard.Platform.Internal.Audit;

namespace SwitchBoard.Platform.Application.Audit;

public static class RefreshAuditIntegrityHandler
{
    /// <summary>
    /// Has the trail walked once, keeps what was found with the instant it was reached, and says a trail that
    /// does not verify. A store that refuses the walk is a failure handed back; what was kept before stays.
    /// </summary>
    // SECURITY INVARIANT: a trail that does not verify is evidence, not an outage. It is said and kept; nothing
    // is stopped by it, and entries go on being recorded. It is said once, as an error, with the place and the
    // kind, and again only when what is found changes: something that is asked every day says what is wrong
    // with it once.
    public static async Task<Result<AuditIntegrityDto, Error>> Handle(
        RefreshAuditIntegrity command,
        IControlAuditRepository audit,
        IAuditIntegrityRecord record,
        TimeProvider timeProvider,
        ILogger logger,
        CancellationToken cancellation)
    {
        var walked = await audit.VerifyAsync(cancellation);
        if (!walked.TryGetValue(out var integrity, out var refused))
        {
            return refused;
        }

        var verification = new AuditVerification(integrity, timeProvider.GetUtcNow());
        var before = record.Replace(verification)?.Integrity;

        // The kind is written as its name, in whatever way the program that hosts this writes its log.
        if (integrity.FirstBreak is { } broken)
        {
            if (before?.FirstBreak != broken)
            {
                logger.LogError(
                    "The audit trail does not verify. The first break is at entry {Sequence}, and is of the kind {Kind}: {Meaning}. The {EntriesChecked} entries before it follow from each other; what the trail holds from that entry on is not vouched for. Entries go on being recorded.",
                    broken.Sequence,
                    broken.Kind.ToString(),
                    broken.Meaning,
                    integrity.EntriesChecked);
            }
        }
        else if (before?.FirstBreak is { } mended)
        {
            logger.LogWarning(
                "The audit trail verifies again: the {EntriesChecked} entries it holds follow from each other. At the verification before, the first break was at entry {Sequence}, of the kind {Kind}. Either that entry has since been dropped with the oldest, or the links were made again.",
                integrity.EntriesChecked,
                mended.Sequence,
                mended.Kind.ToString());
        }

        return verification.ToDto();
    }
}
