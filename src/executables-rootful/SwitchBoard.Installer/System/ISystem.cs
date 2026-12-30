namespace SwitchBoard.Installer.System;

public interface ISystem
{
    bool IsSandbox { get; }
    string RootPrefix { get; }
    IDisposable AcquireLock();
    void EnsureDirectory(string path, int mode, string owner, string group);
    string CreateStagingDirectory(string releasesDirectory);
    void PublishStagedReleaseExclusive(string releasesDirectory, string stagingName, string versionName);
    IReadOnlyList<string> ListDirectoryNames(string directoryPath);
    void DeleteReleaseEntry(string releasesDirectory, string entryName);
    void EnsurePrivateFileIfPresent(string path);
    void PlaceFileAtomically(string path, ReadOnlySpan<byte> content, int mode, string owner, string group);
    bool HasOwnedPrivateDirectory(string path);
    byte[] ReadFileBounded(string path, int maxBytes);
    byte[] ReadExternalInputBounded(string path, int maxBytes);
    bool IsExternalRegularFile(string path);
    string? GetConsoleUser();
    bool Exists(string path);
    bool HasPermissions(string path, int mode, string owner, string group);
    string? ReadLink(string path);
    bool ExternalPathOverlapsDirectory(string managedDirectory, string externalPath);
    void DeleteFileNoFollow(string path);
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
