using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Options;
using SwitchBoard.Platform.Abstractions.Storage;

namespace SwitchBoard.Platform.Persistence.Storage;

/// <summary>Decides where SwitchBoard's database lives and keeps that location private to its owner.</summary>
public sealed class SwitchBoardStorage : IStorageLocation
{
    public const string DataDirectoryVariable = "SWITCHBOARD_DATA_DIR";

    /// <summary>
    /// The file the store is kept in. It is the second store SwitchBoard has had: the first, <c>switchboard.db</c>,
    /// was replaced and not migrated. A store that is replaced and not migrated gets a new name, so that an
    /// earlier release, gone back to, never opens a store it does not know, and this one never opens the
    /// earlier one. The installer deletes the earlier file.
    /// </summary>
    public const string DatabaseFileName = "switchboard-2.db";

    private const UnixFileMode OwnerOnlyDirectory =
        UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;

    private const UnixFileMode OwnerOnlyFile = UnixFileMode.UserRead | UnixFileMode.UserWrite;

    public SwitchBoardStorage(IOptions<StorageOptions> options)
    {
        ArgumentNullException.ThrowIfNull(options);

        // SECURITY INVARIANT: a program started without a store cannot fall back to one in the caller's
        // home. Refuse before resolving any path, so even mistaken use makes no directory or database.
        if (!options.Value.Available)
        {
            throw new InvalidOperationException("This program was started without a store.");
        }

        DataDirectory = Path.GetFullPath(ResolveDataDirectory(options.Value.DataDirectory));
        DatabasePath = Path.Combine(DataDirectory, DatabaseFileName);
        ConnectionString = new SqliteConnectionStringBuilder
        {
            DataSource = DatabasePath,
            ForeignKeys = true,
        }.ToString();
    }

    public string DataDirectory { get; }

    public string DatabasePath { get; }

    public string ConnectionString { get; }

    // SECURITY INVARIANT: the data directory is owner-only (0700). Whoever can write the database can mint
    // access tokens, so the directory's permissions are the gate for token administration. If they cannot be
    // enforced, for example because another account owns the directory, startup fails rather than continuing.
    public void EnsureProtectedDirectory()
    {
        Directory.CreateDirectory(DataDirectory, OwnerOnlyDirectory);
        File.SetUnixFileMode(DataDirectory, OwnerOnlyDirectory);
    }

    /// <summary>Restricts the database and its journal files to their owner.</summary>
    public void ProtectDatabaseFiles()
    {
        foreach (var path in new[] { DatabasePath, DatabasePath + "-wal", DatabasePath + "-shm" })
        {
            if (File.Exists(path))
            {
                File.SetUnixFileMode(path, OwnerOnlyFile);
            }
        }
    }

    private static string ResolveDataDirectory(string? configured)
    {
        if (!string.IsNullOrWhiteSpace(configured))
        {
            return configured;
        }

        var fromEnvironment = Environment.GetEnvironmentVariable(DataDirectoryVariable);
        if (!string.IsNullOrWhiteSpace(fromEnvironment))
        {
            return fromEnvironment;
        }

        var applicationData = Environment.GetFolderPath(
            Environment.SpecialFolder.LocalApplicationData,
            Environment.SpecialFolderOption.DoNotVerify);
        return Path.Combine(applicationData, "SwitchBoard");
    }
}
