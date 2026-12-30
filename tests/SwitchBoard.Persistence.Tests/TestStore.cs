using SwitchBoard.Kernel;
using SwitchBoard.Machine.Persistence;
using SwitchBoard.Network.Persistence;
using SwitchBoard.Platform.Persistence;
using SqliteStoreConnection = SwitchBoard.Platform.Persistence.SqliteStoreConnection;

namespace SwitchBoard.Persistence.Tests;

internal sealed class FakeTimeProvider : TimeProvider
{
    private DateTimeOffset _now = new(2026, 5, 1, 12, 34, 56, TimeSpan.Zero);

    public override DateTimeOffset GetUtcNow() => _now;

    public void Advance(TimeSpan elapsed) => _now += elapsed;
}

internal sealed class TestStore : IDisposable
{
    // SQLite's NOFOLLOW rejects the /var symlink in the usual macOS temporary path.
    private readonly DirectoryInfo _root = Directory.CreateDirectory(
        Path.Combine("/private/tmp", $"switchboard-persistence-{Guid.NewGuid():N}"),
        UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);

    private TestStore()
    {
        Location = new(Path.Combine(_root.FullName, "data", "switchboard-3.db"));
        Migrator = new(Location,
            [new PlatformStoreMigration(), new PlatformPreferencesMigration(), new NetworkStoreMigration(), new MachineStoreMigration()], Clock);
    }

    internal StorageLocation Location { get; }
    internal StoreMigrator Migrator { get; }
    internal FakeTimeProvider Clock { get; } = new();
    internal DateTimeOffset Now => Clock.GetUtcNow();

    internal static async Task<TestStore> CreateAsync()
    {
        var store = new TestStore();
        try
        {
            Succeeded(await store.Migrator.MigrateAsync());
            return store;
        }
        catch
        {
            store.Dispose();
            throw;
        }
    }

    internal static void Succeeded(UnitResult result) =>
        Assert.True(result.IsSuccess, result.IsFailure ? result.Error.Message : null);

    internal SqliteStoreConnection Open() => SqliteStoreConnection.Open(Location, default).Value;

    internal long Scalar(string sql)
    {
        using var db = Open();
        using var row = db.Prepare(sql);
        row.RequireRow();
        return row.Integer(0);
    }

    internal string Text(string sql)
    {
        using var db = Open();
        using var row = db.Prepare(sql);
        row.RequireRow();
        return row.Text(0);
    }

    internal void Execute(string sql)
    {
        using var db = Open();
        db.Execute(sql);
    }

    public void Dispose() => _root.Delete(recursive: true);
}
