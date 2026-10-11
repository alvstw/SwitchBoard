using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Internal.Audit;

namespace SwitchBoard.Platform.Application.Audit;

public static class GetRecentControlAuditHandler
{
    public static async Task<Result<ControlAuditTrailDto, Error>> Handle(
        GetRecentControlAudit query,
        IControlAuditRepository audit,
        IAuditIntegrityRecord integrity,
        CancellationToken cancellation)
    {
        var limit = Math.Clamp(query.Limit, 1, ControlAuditConsts.MaxPageSize);
        var entries = await audit.GetRecentAsync(limit, cancellation);

        // The trail says how far back it reaches with every answer, so that what it dropped is never silent.
        var extent = await audit.GetExtentAsync(cancellation);

        // And what the last verification of its chain found, as old as that is. The trail is not walked for an
        // answer: a walk reads every entry it holds, and this is asked every few seconds.
        return new ControlAuditTrailDto(
            [.. entries.Select(entry => entry.ToDto())],
            extent.Dropped,
            extent.OldestKeptAt,
            integrity.Last?.ToDto());
    }
}
