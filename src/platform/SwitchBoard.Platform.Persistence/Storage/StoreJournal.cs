using CSharpFunctionalExtensions;
using Microsoft.Data.Sqlite;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Platform.Abstractions.Storage;

namespace SwitchBoard.Platform.Persistence.Storage;

/// <summary>
/// The journal of the SQLite store: its write-ahead log. SQLite moves the log into the database by itself as
/// it fills, and then writes over the same file again, so the file keeps the size of the largest piece of work
/// it ever carried. Cutting it back is asked for here, by whoever has just removed a great deal.
/// </summary>
internal sealed class StoreJournal(SwitchBoardDbContext dbContext) : IStoreJournal
{
    private const string NotCutBack = "The store's journal was not cut back";

    // Moves the whole log into the database and truncates the log's file. It answers with one row, whose first
    // value says whether a reader or a writer stood in the way; it does not wait for one to finish.
    private const string Checkpoint = "PRAGMA wal_checkpoint(TRUNCATE)";

    public async Task<UnitResult<Error>> CheckpointAsync(CancellationToken cancellationToken)
    {
        try
        {
            // Done means observed: the store says itself whether it finished.
            var blocked = await dbContext.AskDirectlyAsync(Checkpoint, row => row.GetInt64(0) != 0, cancellationToken);
            return blocked.Contains(true)
                ? new StoreUnavailableError($"{NotCutBack}: the store was being read or written at that moment.")
                : UnitResult.Success<Error>();
        }
        catch (SqliteException refused)
        {
            return refused.ToError(NotCutBack);
        }
    }
}
