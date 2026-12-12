using SwitchBoard.Release;

namespace SwitchBoard.Composition;

public sealed record SwitchBoardRuntimeOptions(
    string StoreFilePath = "/Library/Application Support/SwitchBoard/data/switchboard-3.db",
    string RootDaemonSocketPath = "/Library/Application Support/SwitchBoard/run/root-daemon/daemon.sock",
    string ProviderRootPath = "/Library/Application Support/SwitchBoard/engine/providers",
    string StagingDirectoryPath = "/Library/Application Support/SwitchBoard/data/staging",
    TimeProvider? Clock = null,
    TimeSpan? PosturePerSourceDeadline = null,
    bool EnableBackgroundPolling = true,
    string StateDirectoryPath = "/Library/Application Support/SwitchBoard/state",
    string? RequiredDownloadUrlPrefix = PinnedReleaseTrust.DefaultDownloadUrlPrefix)
{
    public static SwitchBoardRuntimeOptions ForSandboxRoot(
        string sandboxRoot, TimeProvider? clock = null, bool enableBackgroundPolling = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sandboxRoot);
        var baseDir = Path.Combine(Path.GetFullPath(sandboxRoot), "Library", "Application Support", "SwitchBoard");
        return new(
            Path.Combine(baseDir, "data", "switchboard-3.db"),
            Path.Combine(baseDir, "run", "root-daemon", "daemon.sock"),
            Path.Combine(baseDir, "engine", "providers"),
            Path.Combine(baseDir, "data", "staging"),
            Clock: clock,
            EnableBackgroundPolling: enableBackgroundPolling,
            StateDirectoryPath: Path.Combine(baseDir, "state"));
    }
}
