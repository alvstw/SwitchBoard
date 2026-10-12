using Microsoft.EntityFrameworkCore;
using SwitchBoard.Platform.Abstractions.Storage;

namespace SwitchBoard.Machine.Persistence;

/// <summary>The machine module's part of bringing the store up to date. The platform's migrator runs it after its own.</summary>
internal sealed class MachineStoreMigration(MachineDbContext dbContext) : IStoreMigration
{
    public async Task<IReadOnlyList<string>> MigrateAsync(CancellationToken cancellationToken)
    {
        var pending = (await dbContext.Database.GetPendingMigrationsAsync(cancellationToken)).ToArray();

        // Only when there is something to apply. Applying takes a lock in the store, and a program stopped
        // while it holds one leaves it behind: the less often it is taken, the less often that can happen.
        if (pending.Length > 0)
        {
            await dbContext.Database.MigrateAsync(cancellationToken);
        }

        return pending;
    }
}
