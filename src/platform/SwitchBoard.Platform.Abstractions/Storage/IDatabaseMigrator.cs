namespace SwitchBoard.Platform.Abstractions.Storage;

/// <summary>
/// Brings the database schema up to date: the platform's tables, and then those of every owner that registered
/// an <see cref="IStoreMigration"/>. Used by the daemon at startup and by the CLI.
/// </summary>
public interface IDatabaseMigrator
{
    /// <summary>Applies pending migrations and returns the ones that were applied.</summary>
    Task<IReadOnlyList<string>> MigrateAsync(CancellationToken cancellationToken);
}
