using System.Runtime.InteropServices;
using SwitchBoard.Kernel;

namespace SwitchBoard.Platform.Persistence;

internal static partial class SqliteNative
{
    private const string Library = "/usr/lib/libsqlite3.dylib";

    internal const int ReadWrite = 0x02;
    internal const int Create = 0x04;
    internal const int Row = 100;
    internal const int Done = 101;
    internal const int Integer = 1;
    internal const int Text = 3;
    internal const int Null = 5;
    internal static readonly nint Transient = -1;

    [LibraryImport(Library, EntryPoint = "sqlite3_open_v2", StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int Open(string path, out nint db, int flags, nint vfs);

    [LibraryImport(Library, EntryPoint = "sqlite3_close_v2")]
    internal static partial int Close(nint db);

    [LibraryImport(Library, EntryPoint = "sqlite3_prepare_v2")]
    internal static unsafe partial int Prepare(nint db, byte* sql, int bytes, out nint statement, out byte* tail);

    [LibraryImport(Library, EntryPoint = "sqlite3_bind_int64")]
    internal static partial int BindInteger(nint statement, int index, long value);

    [LibraryImport(Library, EntryPoint = "sqlite3_bind_null")]
    internal static partial int BindNull(nint statement, int index);

    [LibraryImport(Library, EntryPoint = "sqlite3_bind_text", StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int BindText(nint statement, int index, string value, int bytes, nint destructor);

    [LibraryImport(Library, EntryPoint = "sqlite3_step")]
    internal static partial int Step(nint statement);

    [LibraryImport(Library, EntryPoint = "sqlite3_column_type")]
    internal static partial int ColumnType(nint statement, int column);

    [LibraryImport(Library, EntryPoint = "sqlite3_column_int64")]
    internal static partial long ColumnInteger(nint statement, int column);

    [LibraryImport(Library, EntryPoint = "sqlite3_column_text")]
    internal static unsafe partial byte* ColumnText(nint statement, int column);

    [LibraryImport(Library, EntryPoint = "sqlite3_column_bytes")]
    internal static partial int ColumnBytes(nint statement, int column);

    [LibraryImport(Library, EntryPoint = "sqlite3_finalize")]
    internal static partial int FinalizeStatement(nint statement);

    [LibraryImport(Library, EntryPoint = "sqlite3_changes")]
    internal static partial int Changes(nint db);

    internal static void Check(int code)
    {
        if (code != 0)
        {
            // Keep native diagnostics, SQL and bound values out of returned errors.
            throw new StoreException((code & 0xff) switch
            {
                5 or 6 => new TimeoutError("The store is busy."),
                19 => new ConflictError("The write conflicts with a store constraint."),
                _ => new UnavailableError("SQLite could not complete the store operation.", code.ToString()),
            });
        }
    }
}

internal sealed class StoreException(Error error) : Exception(error.Message)
{
    internal Error Error { get; } = error;
}
