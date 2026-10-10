using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Options;

namespace SwitchBoard.Persistence.Storage;

/// <summary>Decides where SwitchBoard's database lives and keeps that location private to its owner.</summary>
public sealed class SwitchBoardStorage
{
    public const string DataDirectoryVariable = "SWITCHBOARD_DATA_DIR";
    public const string DatabaseFileName = "switchboard.db";

    private const UnixFileMode OwnerOnlyDirectory =
        UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;

    private const UnixFileMode OwnerOnlyFile = UnixFileMode.UserRead | UnixFileMode.UserWrite;

    public SwitchBoardStorage(IOptions<StorageOptions> options)
    {
        ArgumentNullException.ThrowIfNull(options);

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
        if (OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(DataDirectory);
            return;
        }

        Directory.CreateDirectory(DataDirectory, OwnerOnlyDirectory);
        File.SetUnixFileMode(DataDirectory, OwnerOnlyDirectory);
    }

    /// <summary>Restricts the database and its journal files to their owner.</summary>
    public void ProtectDatabaseFiles()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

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
