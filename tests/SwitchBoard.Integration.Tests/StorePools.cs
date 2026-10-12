using Microsoft.Data.Sqlite;

namespace SwitchBoard.Integration.Tests;

/// <summary>
/// Closes the pooled connections to one store, and to no other. Test classes run side by side, each with a
/// store of its own, and closing every pooled connection of the process, as these tests once did, closes
/// another test's connection under it: a test that had nothing to do with it then failed, once in many runs
/// and only on a busy machine.
/// </summary>
internal static class StorePools
{
    /// <summary>
    /// Closes them, by every way a pooled connection to that file is opened here: the platform's own, the machine
    /// module's, which waits for the store as long as its statements do, and the two the tests open by hand. A connection opened with pooling off is in no pool.
    /// </summary>
    public static void CloseFor(string databasePath)
    {
        string[] ways =
        [
            new SqliteConnectionStringBuilder { DataSource = databasePath, ForeignKeys = true }.ToString(),
            new SqliteConnectionStringBuilder { DataSource = databasePath, ForeignKeys = true, DefaultTimeout = 5 }.ToString(),
            $"Data Source={databasePath}",
            $"Data Source={databasePath};Mode=ReadOnly",
        ];

        foreach (var way in ways)
        {
            using var one = new SqliteConnection(way);
            SqliteConnection.ClearPool(one);
        }
    }
}
