using SwitchBoard.Kernel;
using SwitchBoard.Platform.Abstractions;

namespace SwitchBoard.Platform.Persistence;

public sealed class StoreMigrator(IStorageLocation location, IEnumerable<IStoreMigration> migrations, TimeProvider clock)
{
    private readonly IStoreMigration[] _migrations = migrations
        .OrderBy(migration => migration.OwnerName, StringComparer.Ordinal)
        .ThenBy(migration => migration.TargetVersion)
        .ToArray();

    public ValueTask<UnitResult> MigrateAsync(CancellationToken cancellationToken = default) =>
        SqliteStoreConnection.Write(location, cancellationToken, db =>
        {
            db.Execute("""
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    owner_name TEXT NOT NULL,
                    version INTEGER NOT NULL CHECK (version >= 1),
                    applied_at_utc TEXT NOT NULL,
                    PRIMARY KEY (owner_name, version)
                ) STRICT;
                """);

            IStoreMigration? previous = null;
            foreach (var migration in _migrations)
            {
                if (string.IsNullOrWhiteSpace(migration.OwnerName) || migration.TargetVersion < 1 ||
                    (previous?.OwnerName == migration.OwnerName && previous.TargetVersion == migration.TargetVersion))
                {
                    throw new StoreException(new InvalidValueError("A store migration has an invalid or duplicate identity."));
                }

                previous = migration;
                if (Applied(db, migration))
                {
                    continue;
                }

                foreach (var statement in migration.Statements)
                {
                    db.Execute(statement);
                }

                using var mark = db.Prepare("""
                    INSERT INTO schema_migrations (owner_name, version, applied_at_utc) VALUES (?1, ?2, ?3);
                    """);
                mark.Bind(1, migration.OwnerName);
                mark.Bind(2, migration.TargetVersion);
                mark.BindUtc(3, clock.GetUtcNow());
                mark.Execute();
            }
        });

    private static bool Applied(SqliteStoreConnection db, IStoreMigration migration)
    {
        using var find = db.Prepare("""
            SELECT applied_at_utc FROM schema_migrations WHERE owner_name = ?1 AND version = ?2;
            """);
        find.Bind(1, migration.OwnerName);
        find.Bind(2, migration.TargetVersion);
        if (!find.Read())
        {
            return false;
        }

        _ = find.Utc(0);
        return true;
    }
}
