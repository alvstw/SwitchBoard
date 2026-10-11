using System.Data;
using System.Data.Common;
using System.Globalization;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;

namespace SwitchBoard.Platform.Persistence.Storage;

/// <summary>
/// Sends a statement to the store on the context's own connection, past EF Core's command pipeline. The
/// store's upkeep goes this way, and what the upkeep's statements are made of is read this way too. There is
/// one reason for it: EF Core writes lines of its own to the log for a statement that fails, and a trim that
/// the store refuses is to be said once, by whoever asked for it. A statement sent here throws what the store
/// threw, and nothing is written anywhere about it.
/// </summary>
internal static class DirectStatements
{
    /// <summary>
    /// How long a statement of the store's upkeep waits when something else holds the store. Nothing waits on
    /// the upkeep, and it is due again the next day, so it gives up long before a request would.
    /// </summary>
    internal const int WaitsSeconds = 5;

    // The instants a stored number can be read as: the first and the last millisecond a DateTimeOffset holds.
    private const string EarliestInstant = "-62135596800000";
    private const string LatestInstant = "253402300799999";

    /// <summary>
    /// A column that holds an instant, read as input: the number where it is one that can be an instant, and
    /// nothing where it is anything else.
    /// </summary>
    // SECURITY INVARIANT: what is read back from the store is input. Whoever can write the file can put a
    // text, a fraction, or a number too large in a column, and that must neither stop the upkeep nor be
    // converted into an instant it does not say.
    public static string AsInstant(string column) =>
        $"CASE WHEN typeof({column}) = 'integer' AND {column} BETWEEN {EarliestInstant} AND {LatestInstant} THEN {column} END";

    /// <summary>
    /// A column that holds a link of the audit trail's chain, read as input: the bytes where they are as many
    /// as a link is, and nothing where the column holds anything else.
    /// </summary>
    public static string AsLink(string column, int length) =>
        $"CASE WHEN typeof({column}) = 'blob' AND length({column}) = {length} THEN {column} END";

    /// <summary>
    /// A column that holds a number of the audit trail, read as input: the number where it is one, and nothing
    /// where the column holds anything else.
    /// </summary>
    /// <param name="column">The column.</param>
    /// <param name="atLeast">The least it can be: one for the number an entry bears, nought for a count of entries.</param>
    public static string AsNumber(string column, int atLeast) => $"CASE WHEN {IsNumber(column, atLeast)} THEN {column} END";

    /// <summary>
    /// Whether a column holds a number of the audit trail: a whole one, no less than <paramref name="atLeast"/>,
    /// that another can follow. The largest number the store can hold is none: what is given next is always
    /// one more than the last, and nothing is one more than that.
    /// </summary>
    public static string IsNumber(string column, int atLeast) => string.Create(
        CultureInfo.InvariantCulture,
        $"typeof({column}) = 'integer' AND {column} >= {atLeast} AND {column} < {long.MaxValue}");

    public static DateTimeOffset? ReadInstant(this DbDataReader row, int column) =>
        row.IsDBNull(column) ? null : DateTimeOffset.FromUnixTimeMilliseconds(row.GetInt64(column));

    public static long? ReadNumber(this DbDataReader row, int column) => row.IsDBNull(column) ? null : row.GetInt64(column);

    /// <summary>Asks the store a question and reads every row of the answer.</summary>
    public static async Task<List<TRow>> AskDirectlyAsync<TRow>(
        this SwitchBoardDbContext dbContext,
        string statement,
        Func<DbDataReader, TRow> read,
        CancellationToken cancellationToken,
        params SqliteParameter[] values)
    {
        var connection = dbContext.Database.GetDbConnection();
        var opened = await OpenAsync(connection, cancellationToken);
        try
        {
            await using var command = Command(dbContext, connection, statement, values);
            await using var answer = await command.ExecuteReaderAsync(cancellationToken);

            var rows = new List<TRow>();
            while (await answer.ReadAsync(cancellationToken))
            {
                rows.Add(read(answer));
            }

            return rows;
        }
        finally
        {
            await CloseAsync(connection, opened);
        }
    }

    /// <summary>
    /// Asks the store a question and hands the rows of the answer over one at a time, for as long as they are
    /// taken. Nothing of the answer is kept: what is asked of a whole table is read in the room one row takes.
    /// </summary>
    public static async Task ReadDirectlyAsync(
        this SwitchBoardDbContext dbContext,
        string statement,
        Func<DbDataReader, bool> take,
        CancellationToken cancellationToken,
        params SqliteParameter[] values)
    {
        var connection = dbContext.Database.GetDbConnection();
        var opened = await OpenAsync(connection, cancellationToken);
        try
        {
            await using var command = Command(dbContext, connection, statement, values);
            await using var answer = await command.ExecuteReaderAsync(cancellationToken);

            while (await answer.ReadAsync(cancellationToken))
            {
                if (!take(answer))
                {
                    break;
                }
            }
        }
        finally
        {
            await CloseAsync(connection, opened);
        }
    }

    /// <summary>
    /// Does several things to the store as one step under its write lock: all of them are done, or none is, and
    /// nothing else writes the store in between. The lock is taken as the step begins, not when it first
    /// writes, so that what the step reads is still so when it writes.
    /// </summary>
    public static Task<TResult> InOneStepAsync<TResult>(this SwitchBoardDbContext dbContext, Func<Task<TResult>> work, CancellationToken cancellationToken) =>
        InsideAsync(dbContext, "BEGIN IMMEDIATE", work, cancellationToken);

    /// <summary>
    /// Asks the store several questions about one moment: what one of them is answered with, the others are
    /// answered with too, whatever is written meanwhile. It takes no lock, and holds no writer up.
    /// </summary>
    public static Task<TResult> AtOneMomentAsync<TResult>(this SwitchBoardDbContext dbContext, Func<Task<TResult>> work, CancellationToken cancellationToken) =>
        InsideAsync(dbContext, "BEGIN", work, cancellationToken);

    // The statements that begin and end it go to the store directly, like those between them, so a store that
    // refuses is met as what the store threw and nothing is written about it anywhere. The connection is kept
    // open from the first to the last: closed in between, it would go back to be used by something else with
    // the step still open on it.
    private static async Task<TResult> InsideAsync<TResult>(SwitchBoardDbContext dbContext, string begin, Func<Task<TResult>> work, CancellationToken cancellationToken)
    {
        // Inside a step the context has open, this is part of that step, and is ended or taken back with it.
        if (dbContext.Database.CurrentTransaction is not null)
        {
            return await work();
        }

        var connection = dbContext.Database.GetDbConnection();
        var opened = await OpenAsync(connection, cancellationToken);
        try
        {
            await dbContext.ChangeDirectlyAsync(begin, cancellationToken);
            try
            {
                var done = await work();
                await dbContext.ChangeDirectlyAsync("COMMIT", CancellationToken.None);
                return done;
            }
            catch
            {
                await TakeBackAsync(dbContext);
                throw;
            }
        }
        finally
        {
            await CloseAsync(connection, opened);
        }
    }

    private static async Task TakeBackAsync(SwitchBoardDbContext dbContext)
    {
        try
        {
            await dbContext.ChangeDirectlyAsync("ROLLBACK", CancellationToken.None);
        }
        catch (SqliteException)
        {
            // The store had taken the step back itself, and there was none left to take back.
        }
    }

    /// <summary>Has the store change something, and answers how many rows that changed.</summary>
    public static async Task<int> ChangeDirectlyAsync(
        this SwitchBoardDbContext dbContext,
        string statement,
        CancellationToken cancellationToken,
        params SqliteParameter[] values)
    {
        var connection = dbContext.Database.GetDbConnection();
        var opened = await OpenAsync(connection, cancellationToken);
        try
        {
            await using var command = Command(dbContext, connection, statement, values);
            return await command.ExecuteNonQueryAsync(cancellationToken);
        }
        finally
        {
            await CloseAsync(connection, opened);
        }
    }

    private static DbCommand Command(SwitchBoardDbContext dbContext, DbConnection connection, string statement, SqliteParameter[] values)
    {
        var command = connection.CreateCommand();
        command.CommandText = statement;

        // Inside a step the context has open, the statement is part of that step.
        command.Transaction = dbContext.Database.CurrentTransaction?.GetDbTransaction();

        // The wait the context was given, where it was given one; otherwise the upkeep's own.
        command.CommandTimeout = dbContext.Database.GetCommandTimeout() ?? WaitsSeconds;
        command.Parameters.AddRange(values);
        return command;
    }

    // The connection is the context's, which opens and closes it around each thing it does. It is left as it
    // was found: closed again if it was opened here, and open if whoever called had it open.
    private static async Task<bool> OpenAsync(DbConnection connection, CancellationToken cancellationToken)
    {
        if (connection.State == ConnectionState.Open)
        {
            return false;
        }

        await connection.OpenAsync(cancellationToken);
        return true;
    }

    private static Task CloseAsync(DbConnection connection, bool opened) => opened ? connection.CloseAsync() : Task.CompletedTask;
}
