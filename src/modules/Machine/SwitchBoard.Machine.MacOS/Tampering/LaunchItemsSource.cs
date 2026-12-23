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
            ResolveUserLaunchAgentsPath(Environment.GetEnvironmentVariable("HOME")))
    {
    }

    internal static string? ResolveUserLaunchAgentsPath(string? home)
    {
        if (string.IsNullOrWhiteSpace(home))
        {
            return null;
        }

        var normalized = home.TrimEnd('/');
        if (normalized.Length == 0 || normalized is "/var/empty" or "/private/var/empty" or "/var" or "/private/var")
        {
            return null;
        }

        if (normalized.StartsWith("/var/", StringComparison.Ordinal))
        {
            normalized = "/private" + normalized;
        }

        return Path.Join(normalized, "Library/LaunchAgents");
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
