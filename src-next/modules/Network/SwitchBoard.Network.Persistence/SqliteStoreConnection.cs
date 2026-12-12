using System.Globalization;
using System.Text;
using System.Text.Json;
using SwitchBoard.Kernel;
using SwitchBoard.Platform.Abstractions;

namespace SwitchBoard.Network.Persistence;

internal sealed class StoreFailure(Error error) : Exception(error.Message)
{
    internal Error Error { get; } = error;

    internal static void Check(int status)
    {
        if (status != 0)
        {
            // Never surface native diagnostics, bound values or deserialization errors.
            throw new StoreFailure(status switch
            {
                5 or 6 => new TimeoutError("The network store is busy."),
                19 => new ConflictError("A network store constraint was violated."),
                _ => new UnavailableError("The network store operation failed.")
            });
        }
    }
}

internal static class StoredValue
{
    private const string Format = "yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'";
    internal static readonly UTF8Encoding Utf8 = new(false, true);

    internal static string Utc(DateTimeOffset value) => value.Offset == TimeSpan.Zero
        ? value.ToString(Format, CultureInfo.InvariantCulture)
        : throw new InvalidDataException();

    internal static DateTimeOffset ParseUtc(string value) =>
        DateTimeOffset.TryParseExact(value, Format, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var utc)
            ? utc : throw new InvalidDataException();

    internal static Guid Id(Guid value) =>
        value.Version == 7 && (value.Variant & 12) == 8 ? value : throw new InvalidDataException();

    internal static T Require<T>(Result<T> result) =>
        result.IsSuccess ? result.Value : throw new InvalidDataException();
}

internal sealed class SqliteStoreConnection : IDisposable
{
    private readonly CancellationToken _token;
    private nint _db;

    private SqliteStoreConnection(IStorageLocation storage, CancellationToken token)
    {
        _token = token;
        var path = storage.StoreFilePath;
        if (!Path.IsPathFullyQualified(path) || path.Contains('\0'))
        {
            throw new InvalidDataException();
        }

        try
        {
            // The platform migrator owns file creation. Never create a second, empty store by accident.
            const int readWriteNoFollow = 0x00000002 | 0x01000000;
            StoreFailure.Check(SqliteNative.Open(path, out _db, readWriteNoFollow, 0));
            using var timeout = Prepare("PRAGMA busy_timeout = 5000;");
            if (!timeout.Read() || timeout.Int(0) != 5000 || timeout.Read())
            {
                throw new InvalidDataException();
            }
            using var journal = Prepare("PRAGMA journal_mode = WAL;");
            if (!journal.Read() || journal.Text(0) != "wal" || journal.Read())
            {
                throw new InvalidDataException();
            }
            Execute("PRAGMA synchronous = FULL;");
            Execute("PRAGMA foreign_keys = ON;");
            Execute("PRAGMA temp_store = MEMORY;");
            using var checks = Prepare("""
                SELECT synchronous, foreign_keys, temp_store
                FROM pragma_synchronous, pragma_foreign_keys, pragma_temp_store
                """);
            if (!checks.Read() || checks.Int(0) != 2 || !checks.Bool(1) || checks.Int(2) != 2)
            {
                throw new InvalidDataException();
            }
        }
        catch
        {
            Dispose();
            throw;
        }
    }

    internal static ValueTask<Result<T>> Read<T>(IStorageLocation storage, CancellationToken token,
        Func<SqliteStoreConnection, T> read) => new(Run(storage, token, false, read));

    internal static ValueTask<Result<T>> Write<T>(IStorageLocation storage, CancellationToken token,
        Func<SqliteStoreConnection, T> write) => new(Run(storage, token, true, write));

    internal static ValueTask<UnitResult> Write(IStorageLocation storage, CancellationToken token,
        Action<SqliteStoreConnection> write)
    {
        var result = Run(storage, token, true, db =>
        {
            write(db);
            return UnitResult.Success();
        });
        return new(result.IsSuccess ? result.Value : UnitResult.Failure(result.Error));
    }

    private static Result<T> Run<T>(IStorageLocation storage, CancellationToken token, bool write,
        Func<SqliteStoreConnection, T> action)
    {
        token.ThrowIfCancellationRequested();
        try
        {
            // Closing this operation's connection rolls back any uncommitted transaction, including on cancellation.
            using var db = new SqliteStoreConnection(storage, token);
            db.Execute(write ? "BEGIN IMMEDIATE;" : "BEGIN;");
            var value = action(db);
            db.Execute("COMMIT;");
            return Result.Success(value);
        }
        catch (StoreFailure failure)
        {
            return failure.Error;
        }
        catch (Exception ex) when (ex is InvalidDataException or JsonException or ArgumentException or OverflowException or FormatException)
        {
            return new InvalidValueError("Invalid network store data.");
        }
    }

    internal SqliteStatement Prepare(string sql, params object?[] values)
    {
        _token.ThrowIfCancellationRequested();
        StoreFailure.Check(SqliteNative.Prepare(_db, sql, -1, out var handle, 0));
        var statement = new SqliteStatement(handle, _token);
        try
        {
            if (values.Length > 0)
            {
                statement.Bind(values);
            }
            return statement;
        }
        catch
        {
            statement.Dispose();
            throw;
        }
    }

    internal int Execute(string sql, params object?[] values)
    {
        using var statement = Prepare(sql);
        statement.Execute(values);
        return SqliteNative.Changes(_db);
    }

    public void Dispose()
    {
        if (_db != 0)
        {
            SqliteNative.Close(_db);
            _db = 0;
        }
    }
}

internal sealed class SqliteStatement(nint handle, CancellationToken token) : IDisposable
{
    internal void Bind(params object?[] values)
    {
        if (values.Length != SqliteNative.ParameterCount(handle))
        {
            throw new InvalidOperationException("Incorrect parameter count.");
        }
        for (var i = 0; i < values.Length; ++i)
        {
            int index = i + 1;
            StoreFailure.Check(values[i] switch
            {
                null => SqliteNative.BindNull(handle, index),
                bool b => SqliteNative.BindInteger(handle, index, b ? 1 : 0),
                int n => SqliteNative.BindInteger(handle, index, n),
                long n => SqliteNative.BindInteger(handle, index, n),
                Guid id => BindText(index, StoredValue.Id(id).ToString("D")),
                DateTimeOffset time => BindText(index, StoredValue.Utc(time)),
                string text => BindText(index, text),
                _ => throw new InvalidOperationException("Unsupported parameter type.")
            });
        }
    }

    private int BindText(int index, string text) =>
        SqliteNative.BindText(handle, index, text, StoredValue.Utf8.GetByteCount(text), -1);

    internal void Execute(params object?[] values)
    {
        Bind(values);
        if (Read())
        {
            throw new InvalidOperationException("Unexpected result row.");
        }
        StoreFailure.Check(SqliteNative.Reset(handle));
    }

    internal bool Read()
    {
        token.ThrowIfCancellationRequested();
        var status = SqliteNative.Step(handle);
        if (status is not (100 or 101))
        {
            StoreFailure.Check(status);
        }
        return status == 100;
    }

    internal bool IsNull(int i) => SqliteNative.Type(handle, i) == 5;
    internal long Long(int i) => SqliteNative.Type(handle, i) == 1
        ? SqliteNative.Integer(handle, i) : throw new InvalidDataException();
    internal long? OptionalLong(int i) => IsNull(i) ? null : Long(i);
    internal int Int(int i) => checked((int)Long(i));
    internal int? OptionalInt(int i) => IsNull(i) ? null : Int(i);
    internal bool Bool(int i) => Int(i) switch { 0 => false, 1 => true, _ => throw new InvalidDataException() };
    internal DateTimeOffset Utc(int i) => StoredValue.ParseUtc(Text(i));
    internal Guid Id(int i) => StoredValue.Id(Guid.ParseExact(Text(i), "D"));
    internal Guid? OptionalId(int i) => IsNull(i) ? null : Id(i);
    internal string? OptionalText(int i) => IsNull(i) ? null : Text(i);

    internal unsafe string Text(int i)
    {
        if (SqliteNative.Type(handle, i) != 3)
        {
            throw new InvalidDataException();
        }
        var text = SqliteNative.Text(handle, i);
        return text != 0 ? StoredValue.Utf8.GetString((byte*)text, SqliteNative.Bytes(handle, i))
            : throw new InvalidDataException();
    }

    public void Dispose() => SqliteNative.Finish(handle);
}
