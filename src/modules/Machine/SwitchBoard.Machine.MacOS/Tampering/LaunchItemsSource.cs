using SwitchBoard.Kernel;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Internal.Posture;

namespace SwitchBoard.Machine.MacOS.Tampering;

internal sealed class LaunchItemsSource(
    IRunningMacOsVersionProvider versionProvider,
    string launchDaemons,
    string launchAgents,
    string? userLaunchAgents = null)
    : WatchedSetSource(versionProvider, WatchedSet.LaunchItems, "/Library/LaunchDaemons, /Library/LaunchAgents, ~/Library/LaunchAgents")
{
    internal LaunchItemsSource(IRunningMacOsVersionProvider versionProvider)
        : this(versionProvider, "/Library/LaunchDaemons", "/Library/LaunchAgents",
            Environment.GetEnvironmentVariable("HOME") is { Length: > 0 } home ? Path.Join(home, "Library/LaunchAgents") : null)
    {
    }

    protected override UnitResult Read(WatchedMembers members, CancellationToken cancellationToken)
    {
        UnitResult ReadScope(string folder, string scope) =>
            WatchedFiles.ReadFolder(members, folder, scope, ".plist", cancellationToken, skipLinks: false, recordLinks: true);

        return ReadScope(launchDaemons, "system-daemon")
            .Bind(() => ReadScope(launchAgents, "system-agent"))
            .Bind(() => userLaunchAgents is null ? UnitResult.Success() : ReadScope(userLaunchAgents, "user-agent"));
    }
}
