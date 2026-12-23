namespace SwitchBoard.Installer.System;

public interface ISystem
{
    bool IsSandbox { get; }
    string RootPrefix { get; }
    IDisposable AcquireLock();
    void EnsureDirectory(string path, int mode, string owner, string group);
    DirectoryIdentity CreateDirectoryExclusive(string path, int mode, string owner, string group);
    DirectoryIdentity? ReadDirectoryIdentity(string path);
    FileIdentity? ReadFileIdentity(string path);
    void PublishStagedReleaseExclusive(string releasesDirectory, string stagingName, string versionName, DirectoryIdentity expectedRoot);
    void DeleteEmptyDirectoryIfIdentityMatches(string parentDirectory, string name, DirectoryIdentity expectedIdentity);
    void EnsurePrivateFileIfPresent(string path);
    void PlaceFileAtomically(string path, ReadOnlySpan<byte> content, int mode, string owner, string group);
    DirectoryIdentity EnsureReleaseDirectory(
        string releasesDirectory,
        string entryName,
        DirectoryIdentity expectedRootIdentity,
        string relativeDirectory,
        int mode,
        string owner,
        string group,
        Action<DirectoryIdentity>? beforeExclusiveRename = null,
        IReadOnlyList<DirectoryIdentity>? expectedAncestorIdentities = null);
    void PlaceReleaseFile(
        string releasesDirectory,
        string entryName,
        DirectoryIdentity expectedRootIdentity,
        string relativePath,
        ReadOnlySpan<byte> content,
        int mode,
        string owner,
        string group,
        bool exclusive,
        Action<FileIdentity>? beforeExclusiveRename = null,
        DirectoryIdentity? expectedParentIdentity = null,
        FileIdentity? expectedExistingFileIdentity = null);
    byte[] VerifyReleaseFile(
        string releasesDirectory,
        string entryName,
        DirectoryIdentity? expectedRootIdentity,
        string relativePath,
        int maxBytes,
        int requiredMode,
        string owner,
        string group,
        Action<byte[]> validateContent,
        bool repairPermissions,
        DirectoryIdentity? expectedParentIdentity = null,
        FileIdentity? expectedFileIdentity = null);
    bool HasOwnedPrivateDirectory(string path);
    byte[] ReadFileBounded(string path, int maxBytes);
    byte[] ReadExternalInputBounded(string path, int maxBytes);
    bool IsExternalRegularFile(string path);
    string? GetConsoleUser();
    bool Exists(string path);
    bool HasPermissions(string path, int mode, string owner, string group);
    string? ReadLink(string path);
    bool ExternalPathOverlapsDirectory(string managedDirectory, string externalPath);
    void QuarantineAndDeleteRecordedRelease(
        string releasesDirectory,
        string entryName,
        string quarantineName,
        DirectoryIdentity expectedRoot,
        IReadOnlyList<RecordedAllowedFile> allowedFiles,
        bool requireSignedCorePayload = false,
        PinnedReleaseInventory? pinnedInventory = null,
        Action<string, PinnedReleaseInventory>? beforeQuarantine = null,
        IReadOnlyList<RecordedDirectoryEntry>? allowedDirectories = null,
        bool allowTempInstallDirs = false);
    void DeleteFileNoFollow(string path);
    bool VerifyExistingReleaseFile(
        string releasesDirectory,
        string versionName,
        DirectoryIdentity expectedRootIdentity,
        string subdirectory,
        string fileName,
        string expectedSha256Hex,
        FileIdentity? expectedFileIdentity = null,
        bool skipIfFileIdentityDiffers = false);
    bool DeleteVerifiedReleaseFile(
        string releasesDirectory,
        string versionName,
        DirectoryIdentity expectedRootIdentity,
        string subdirectory,
        string fileName,
        string expectedSha256Hex,
        FileIdentity? expectedFileIdentity = null,
        bool skipIfFileIdentityDiffers = false);
    void DeleteDirectoryRecursive(string path);
    void SetSymlinkAtomically(string linkPath, string targetPath);
    void EnsureServiceAccountAndGroup();
    IReadOnlyList<string> ListOperators();
    void AddOperator(string user);
    void RemoveOperator(string user);
    void InstallScopedSystemTrust(string caPemPath, string caSha256Hex, string policyString);
    void RemoveScopedSystemTrust(string caSha256Hex);
    void LoadServiceJob(string plistPath);
    void UnloadServiceJob(string label, string plistPath);
    ServiceJobPresence CheckServiceJobPresence(string label);
    ServiceJobStatus? InspectServiceJob(string label);
    void VerifyEngineConfigOffline(string enginePath, string configPath, Action? verifyEngineBeforeExecution = null);
    void RequestRootLocalUnseal(string localSockPath);
    void CheckRootStatus(string localSockPath);
    void CheckDaemonTlsKey(string host, int port, string expectedLeafPublicKeyHash);
}

public readonly record struct DirectoryIdentity(int Device, ulong Inode);

public readonly record struct FileIdentity(int Device, ulong Inode);

public sealed record RecordedAllowedFile(
    string RelativePath,
    string Sha256Hex,
    int? ExpectedDevice = null,
    ulong? ExpectedInode = null)
{
    internal FileIdentity? ExpectedFileIdentity =>
        ExpectedDevice is { } dev && ExpectedInode is { } ino ? new(dev, ino) : null;
}

public sealed record RecordedDirectoryEntry(int ParentIndex, string Name, int Device, ulong Inode);

public sealed record RecordedFileEntry(string RelativePath, int Device, ulong Inode, long Size, string Sha256Hex);

public sealed record PinnedReleaseInventory(
    IReadOnlyList<RecordedDirectoryEntry> Directories,
    IReadOnlyList<RecordedFileEntry> Files);

public enum ServiceJobPresence
{
    Absent = 0,
    Loaded = 1,
    Indeterminate = 2,
}

public sealed record ServiceJobStatus(
    string Label,
    string? State,
    string? JobState,
    int? Runs,
    int? LastExitCode,
    string? LastTerminatingSignal)
{
    public bool HasExitedNonZero =>
        (LastExitCode is > 0 || !string.IsNullOrEmpty(LastTerminatingSignal)) &&
        !string.Equals(State, "running", StringComparison.Ordinal) &&
        !string.Equals(JobState, "running", StringComparison.Ordinal);
}

internal static class Modes
{
    internal const int PrivateDir = 448; // 0700
    internal const int GroupDir = 488; // 0750
    internal const int PublicDir = 493; // 0755
    internal const int PrivateFile = 384; // 0600
    internal const int GroupFile = 416; // 0640
    internal const int PublicFile = 420; // 0644
}
