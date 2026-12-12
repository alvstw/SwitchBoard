using System.Globalization;
using System.Text;
using SwitchBoard.Kernel;

namespace SwitchBoard.Platform.Persistence;

internal sealed class SqliteStatement : IDisposable
{
    private const string UtcFormat = "yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'";
    private static readonly UTF8Encoding Utf8 = new(false, true);
    private readonly CancellationToken _cancellationToken;
    private nint _statement;

    internal unsafe SqliteStatement(nint db, string sql, CancellationToken cancellationToken)
    {
        _cancellationToken = cancellationToken;
        var bytes = Utf8.GetBytes(sql);
        fixed (byte* start = bytes)
        {
            SqliteNative.Check(SqliteNative.Prepare(db, start, bytes.Length, out _statement, out var tail));
            // Each migration statement must run in full. Never silently skip a second statement.
            if (_statement == 0 || bytes.AsSpan(checked((int)(tail - start))).ContainsAnyExcept(" \r\n\t"u8))
            {
                Dispose();
                throw new StoreException(new InvalidValueError("Expected one SQLite statement."));
            }
        }
    }

    internal void Bind(int index, long value) => SqliteNative.Check(SqliteNative.BindInteger(_statement, index, value));

    internal void Bind(int index, string? value) =>
        SqliteNative.Check(value is null
            ? SqliteNative.BindNull(_statement, index)
            : SqliteNative.BindText(_statement, index, value, Utf8.GetByteCount(value), SqliteNative.Transient));

    internal static DateTimeOffset RequireUtc(DateTimeOffset value) =>
        value.Offset == TimeSpan.Zero ? value : throw new StoreException(new InvalidValueError("A UTC timestamp is required."));

    internal void BindUtc(int index, DateTimeOffset? value) =>
        Bind(index, value is { } timestamp ? RequireUtc(timestamp).ToString(UtcFormat, CultureInfo.InvariantCulture) : null);

    internal bool Read()
    {
        _cancellationToken.ThrowIfCancellationRequested();
        var code = SqliteNative.Step(_statement);
        if (code == SqliteNative.Row)
        {
            return true;
        }

        if (code != SqliteNative.Done)
        {
            SqliteNative.Check(code);
        }

        return false;
    }

    internal void Execute()
    {
        if (Read())
        {
            throw new InvalidDataException();
        }
    }

    internal void RequireRow()
    {
        if (!Read())
        {
            throw new InvalidDataException();
        }
    }

    internal bool IsNull(int column) => SqliteNative.ColumnType(_statement, column) == SqliteNative.Null;

    internal long Integer(int column) => SqliteNative.ColumnType(_statement, column) == SqliteNative.Integer
        ? SqliteNative.ColumnInteger(_statement, column)
        : throw new InvalidDataException();

    internal bool Boolean(int column) => Integer(column) switch
    {
        0 => false,
        1 => true,
        _ => throw new InvalidDataException(),
    };

    internal unsafe string Text(int column)
    {
        if (SqliteNative.ColumnType(_statement, column) != SqliteNative.Text)
        {
            throw new InvalidDataException();
        }

        var pointer = SqliteNative.ColumnText(_statement, column);
        if (pointer == null)
        {
            throw new InvalidDataException();
        }

        return Utf8.GetString(pointer, SqliteNative.ColumnBytes(_statement, column));
    }

    internal string? OptionalText(int column) => IsNull(column) ? null : Text(column);

    internal Guid Id(int column) =>
        Guid.TryParseExact(Text(column), "D", out var value) ? value : throw new InvalidDataException();

    internal DateTimeOffset Utc(int column)
    {
        var text = Text(column);
        return text.Length == 28 && DateTimeOffset.TryParseExact(text, UtcFormat, CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal, out var value) && value.Offset == TimeSpan.Zero
            ? value : throw new InvalidDataException();
    }

    internal DateTimeOffset? OptionalUtc(int column) => IsNull(column) ? null : Utc(column);

    internal static T Stored<T>(Result<T> value) => value.IsSuccess ? value.Value : throw new InvalidDataException();

    public void Dispose()
    {
        SqliteNative.FinalizeStatement(_statement);
        _statement = 0;
    }
}
