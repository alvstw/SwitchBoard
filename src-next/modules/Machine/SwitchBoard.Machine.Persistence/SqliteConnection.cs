using System.Text;
using System.Text.Unicode;

namespace SwitchBoard.Machine.Persistence;

internal sealed class SqliteException : Exception
{
    internal static void Check(int result)
    {
        if (result != 0)
        {
            throw new SqliteException();
        }
    }
}

/// <summary>One connection per operation. Only the platform migrator creates the database.</summary>
internal sealed class SqliteConnection : IDisposable
{
    private nint _database;

    internal SqliteConnection(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || path.Contains('\0'))
        {
            throw new SqliteException();
        }

        try
        {
            SqliteException.Check(SqliteNative.Open(path, out _database, SqliteNative.OpenReadWrite, 0));
            Execute("PRAGMA busy_timeout = 5000;");
            Execute("PRAGMA journal_mode = WAL;");
            Execute("PRAGMA synchronous = FULL;");
            Execute("PRAGMA foreign_keys = ON;");
            Execute("PRAGMA temp_store = MEMORY;");

            // A successful PRAGMA can still leave the previous mode in force.
            using var mode = Prepare("PRAGMA journal_mode;");
            if (!mode.Read() || mode.Text(0, 3) != "wal"
                || Scalar("PRAGMA synchronous;") != 2
                || Scalar("PRAGMA foreign_keys;") != 1
                || Scalar("PRAGMA busy_timeout;") != 5000
                || Scalar("PRAGMA temp_store;") != 2)
            {
                throw new SqliteException();
            }
        }
        catch
        {
            Dispose();
            throw;
        }
    }

    internal SqliteStatement Prepare(string sql)
    {
        SqliteException.Check(SqliteNative.Prepare(_database, sql, -1, out var statement, 0));
        return new SqliteStatement(statement);
    }

    internal void Execute(string sql)
    {
        using var statement = Prepare(sql);
        while (statement.Read())
        {
            // Run to completion, including pragmas that return a setting.
        }
    }

    internal long Scalar(string sql)
    {
        using var statement = Prepare(sql);
        return statement.Read() && statement.Integer(0) is { } value ? value : throw new SqliteException();
    }

    public void Dispose()
    {
        // SQLite rolls back any uncommitted transaction on close, including on cancellation.
        SqliteNative.Close(_database);
        _database = 0;
    }
}

internal sealed class SqliteStatement(nint statement) : IDisposable
{
    // SQLITE_TRANSIENT makes SQLite copy the marshalled UTF-8 before the native call returns.
    private const nint Transient = -1;
    private nint _statement = statement;

    internal void Bind(int index, int value) =>
        SqliteException.Check(SqliteNative.BindInt(_statement, index, value));

    internal void Bind(int index, string? value) =>
        SqliteException.Check(value is null
            ? SqliteNative.BindNull(_statement, index)
            : SqliteNative.BindText(_statement, index, value, Encoding.UTF8.GetByteCount(value), Transient));

    internal bool Read() => SqliteNative.Step(_statement) switch
    {
        SqliteNative.Row => true,
        SqliteNative.Done => false,
        _ => throw new SqliteException(),
    };

    internal void Insert()
    {
        if (Read())
        {
            throw new SqliteException();
        }

        SqliteException.Check(SqliteNative.Reset(_statement));
    }

    internal bool IsNull(int column) => SqliteNative.ColumnType(_statement, column) == SqliteNative.Null;

    internal long? Integer(int column) =>
        SqliteNative.ColumnType(_statement, column) == SqliteNative.Integer
            ? SqliteNative.ColumnInt64(_statement, column)
            : null;

    // SECURITY INVARIANT: PRES-MACHINE-READERS
    // No type coercion, NUL truncation or UTF-8 replacement can turn a damaged value into a valid one.
    internal unsafe string? Text(int column, int maxBytes)
    {
        if (SqliteNative.ColumnType(_statement, column) != SqliteNative.Text)
        {
            return null;
        }

        var data = SqliteNative.ColumnText(_statement, column);
        var length = SqliteNative.ColumnBytes(_statement, column);
        if (data == 0 || length < 0 || length > maxBytes)
        {
            return null;
        }

        var bytes = new ReadOnlySpan<byte>((void*)data, length);
        return Utf8.IsValid(bytes) && !bytes.Contains((byte)0) ? Encoding.UTF8.GetString(bytes) : null;
    }

    public void Dispose()
    {
        SqliteNative.FinalizeStatement(_statement);
        _statement = 0;
    }
}
