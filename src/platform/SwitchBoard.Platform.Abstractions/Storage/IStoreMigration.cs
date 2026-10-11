namespace SwitchBoard.Platform.Abstractions.Storage;

/// <summary>
/// One owner's part of bringing the store up to date. An owner that keeps tables of its own registers one, and
/// the platform's migrator runs every one of them after its own. So the daemon at start and the command both
/// bring the whole store up to date through one door, and neither knows which owners have tables.
/// </summary>
public interface IStoreMigration
{
    /// <summary>Applies this owner's pending migrations and returns the ones that were applied.</summary>
    Task<IReadOnlyList<string>> MigrateAsync(CancellationToken cancellationToken);
}
