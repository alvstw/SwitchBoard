using Microsoft.EntityFrameworkCore;
using SwitchBoard.Domain.Audit;
using SwitchBoard.Persistence.Configurations;

namespace SwitchBoard.Persistence.Repositories;

internal sealed class EfControlAuditRepository(SwitchBoardDbContext dbContext) : IControlAuditRepository
{
    public async Task AppendAsync(ControlAuditEntry entry, CancellationToken cancellationToken)
    {
        dbContext.ControlAuditEntries.Add(entry);
        await dbContext.SaveChangesAsync(cancellationToken);
    }

    public async Task<IReadOnlyList<ControlAuditEntry>> GetRecentAsync(int limit, CancellationToken cancellationToken) =>
        await dbContext.ControlAuditEntries
            .AsNoTracking()
            .OrderByDescending(entry => EF.Property<long>(entry, ControlAuditEntryConfiguration.SequenceColumn))
            .Take(limit)
            .ToListAsync(cancellationToken);
}
