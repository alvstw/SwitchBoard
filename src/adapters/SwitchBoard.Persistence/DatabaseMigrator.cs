using Microsoft.EntityFrameworkCore;
using SwitchBoard.Persistence.Storage;

namespace SwitchBoard.Persistence;

/// <summary>Brings the database schema up to date. Used by the daemon at startup and by the CLI.</summary>
public sealed class DatabaseMigrator(SwitchBoardDbContext dbContext, SwitchBoardStorage storage)
{
    /// <summary>Applies pending migrations and returns the ones that were applied.</summary>
    public async Task<IReadOnlyList<string>> MigrateAsync(CancellationToken cancellationToken)
    {
        storage.EnsureProtectedDirectory();

        var pending = (await dbContext.Database.GetPendingMigrationsAsync(cancellationToken)).ToArray();
        await dbContext.Database.MigrateAsync(cancellationToken);

        storage.ProtectDatabaseFiles();
        return pending;
    }
}
