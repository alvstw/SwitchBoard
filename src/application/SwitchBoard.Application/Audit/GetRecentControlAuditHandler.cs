using CSharpFunctionalExtensions;
using SwitchBoard.Application.Contracts.Audit;
using SwitchBoard.Domain.Audit;
using SwitchBoard.Domain.Shared.Audit;
using SwitchBoard.Shared.Results;

namespace SwitchBoard.Application.Audit;

public static class GetRecentControlAuditHandler
{
    public static async Task<Result<IReadOnlyList<ControlAuditEntryDto>, Error>> Handle(
        GetRecentControlAudit query,
        IControlAuditRepository audit,
        CancellationToken cancellation)
    {
        var limit = Math.Clamp(query.Limit, 1, ControlAuditConsts.MaxPageSize);
        var entries = await audit.GetRecentAsync(limit, cancellation);
        return Result.Success<IReadOnlyList<ControlAuditEntryDto>, Error>([.. entries.Select(entry => entry.ToDto())]);
    }
}
