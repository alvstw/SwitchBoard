using SwitchBoard.Kernel;
using SwitchBoard.Platform.Abstractions;

namespace SwitchBoard.Platform.Persistence;

internal sealed class SqliteStoreConnection : IDisposable
{
    private readonly CancellationToken _cancellationToken;
    private nint _db;

    private SqliteStoreConnection(IStorageLocation location, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        _cancellationToken = cancellationToken;
        var path = location.StoreFilePath;
        PlatformStorePermissions.Prepare(path);
        try
        {
            SqliteNative.Check(SqliteNative.Open(path, out _db, SqliteNative.ReadWrite | SqliteNative.Create, 0));
            PlatformStorePermissions.SecureDatabase(path);
            using var timeout = Prepare("PRAGMA busy_timeout = 5000;");
            timeout.RequireRow();
            if (timeout.Integer(0) != 5000)
            {
                throw new InvalidDataException();
            }

            timeout.Execute();
            using var journal = Prepare("PRAGMA journal_mode = WAL;");
            journal.RequireRow();
            if (journal.Text(0) != "wal")
            {
                throw new StoreException(new UnavailableError("The store requires WAL mode."));
            }

            journal.Execute();
            Execute("PRAGMA synchronous = FULL;");
            Execute("PRAGMA foreign_keys = ON;");
            Execute("PRAGMA temp_store = MEMORY;");
            using var settings = Prepare("""
                SELECT synchronous, foreign_keys, temp_store
                FROM pragma_synchronous, pragma_foreign_keys, pragma_temp_store;
                """);
            settings.RequireRow();
            if (settings.Integer(0) != 2 || !settings.Boolean(1) || settings.Integer(2) != 2)
            {
                throw new StoreException(new UnavailableError("The required SQLite settings were not applied."));
            }
        }
        catch
        {
            Dispose();
            throw;
        }
    }

    internal int Changes => SqliteNative.Changes(_db);

    internal SqliteStatement Prepare(string sql) => new(_db, sql, _cancellationToken);

    internal void Execute(string sql)
    {
        using var statement = Prepare(sql);
        statement.Execute();
    }

    internal static Result<SqliteStoreConnection> Open(IStorageLocation location, CancellationToken cancellationToken) =>
        Try(() => new SqliteStoreConnection(location, cancellationToken));

    internal static Result<T> Try<T>(Func<T> operation)
    {
        try
        {
            return operation();
        }
        catch (StoreException exception)
        {
            return exception.Error;
        }
        catch (Exception exception) when (exception is InvalidDataException or OverflowException or ArgumentException)
        {
            return new InvalidValueError("A store value is invalid.");
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return new UnavailableError("The store could not be accessed.");
        }
    }

    internal static ValueTask<Result<T>> Read<T>(
        IStorageLocation location, CancellationToken cancellationToken, Func<SqliteStoreConnection, T> read) =>
        ValueTask.FromResult(Try(() =>
        {
            using var db = new SqliteStoreConnection(location, cancellationToken);
            return read(db);
        }));

    internal static ValueTask<Result<int>> WriteCount(
        IStorageLocation location, CancellationToken cancellationToken, Func<SqliteStoreConnection, int> write) =>
        Read(location, cancellationToken, db =>
        {
            db.Execute("BEGIN IMMEDIATE;");
            var count = write(db);
            db.Execute("COMMIT;");
            return count;
        });

    internal static async ValueTask<UnitResult> Write(
        IStorageLocation location, CancellationToken cancellationToken, Action<SqliteStoreConnection> write)
    {
        var result = await WriteCount(location, cancellationToken, db =>
        {
            write(db);
            return db.Changes;
        });
        return result.IsSuccess ? UnitResult.Success() : result.Error;
    }

    public void Dispose()
    {
        // Each operation owns its connection. Closing rolls back any uncommitted
        // transaction, including on cancellation or a failed commit.
        SqliteNative.Close(_db);
        _db = 0;
    }
}
