using Microsoft.Data.Sqlite;
using SwitchBoard.Platform.Abstractions.Storage;

namespace SwitchBoard.Platform.Persistence.Storage;

/// <summary>
/// Turns a refusal by the store into a failure the model can carry. The store's own error text stays here: the
/// message says what was not done, in SwitchBoard's words, and gives SQLite's result code and nothing else of it.
/// </summary>
internal static class StoreRefusal
{
    // SQLITE_BUSY and SQLITE_LOCKED: another connection, in this program or in another, holds what was asked for.
    private const int Busy = 5;
    private const int Locked = 6;

    /// <summary>Whether the store refused because something else holds it, and would not once that has let go.</summary>
    public static bool SaysTheStoreIsHeld(this SqliteException refused) => refused.SqliteErrorCode is Busy or Locked;

    /// <param name="refused">What the store threw.</param>
    /// <param name="notDone">What was not done, as a sentence without its full stop.</param>
    public static StoreUnavailableError ToError(this SqliteException refused, string notDone) => new(
        refused.SaysTheStoreIsHeld()
            ? $"{notDone}: the store is held by something else, and did not come free in time (SQLite result code {refused.SqliteErrorCode})."
            : $"{notDone}: the store refused (SQLite result code {refused.SqliteExtendedErrorCode}).");
}
