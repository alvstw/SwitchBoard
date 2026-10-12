using System.Globalization;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using SwitchBoard.Machine.Persistence.Configurations;
using SwitchBoard.Platform.Abstractions.Storage;

namespace SwitchBoard.Machine.Persistence.Repositories;

/// <summary>
/// Turns a refusal by the store that SwitchBoard expects into a failure the model can carry: a lock it needs is held
/// by something else and did not come free in time, its file cannot be opened, or it does not hold the baseline's
/// tables. Anything else the store throws
/// is a defect, and stays what it is. The store's own error text stays here: the message says what was not done,
/// in SwitchBoard's words, and gives SQLite's result code and nothing else of it.
/// </summary>
internal static class StoreRefusal
{
    // SQLITE_ERROR, SQLITE_BUSY, SQLITE_LOCKED, and SQLITE_CANTOPEN.
    private const int Error = 1;
    private const int Busy = 5;
    private const int Locked = 6;
    private const int CantOpen = 14;

    private static readonly string TablesThere =
        $"SELECT count(*) AS \"Value\" FROM sqlite_master WHERE type = 'table' AND name IN ('{BaselineTables.Sets}', '{BaselineTables.Members}')";

    /// <param name="dbContext">The context the refusal was met on, which is asked whether the tables are there.</param>
    /// <param name="refused">What the store threw.</param>
    /// <param name="notDone">What was not done, as a sentence without its full stop.</param>
    /// <returns>The failure to hand back, or null where the refusal is not one SwitchBoard expects.</returns>
    public static async Task<StoreUnavailableError?> AsExpectedAsync(this MachineDbContext dbContext, SqliteException refused, string notDone)
    {
        var code = refused.SqliteErrorCode.ToString(CultureInfo.InvariantCulture);
        if (refused.SqliteErrorCode is Busy or Locked)
        {
            return new StoreUnavailableError($"{notDone}: the store is held by something else, and did not come free in time (SQLite result code {code}).");
        }

        if (refused.SqliteErrorCode is CantOpen)
        {
            return new StoreUnavailableError($"{notDone}: the store could not be opened (SQLite result code {code}).");
        }

        // A statement the store cannot run is a defect, unless what it names is not there. That is asked of the
        // store, and not read from its words.
        if (refused.SqliteErrorCode is Error
            && await dbContext.Database.SqlQueryRaw<int>(TablesThere).SingleAsync(CancellationToken.None) < 2)
        {
            return new StoreUnavailableError($"{notDone}: the store does not hold the baseline's tables.");
        }

        return null;
    }
}
