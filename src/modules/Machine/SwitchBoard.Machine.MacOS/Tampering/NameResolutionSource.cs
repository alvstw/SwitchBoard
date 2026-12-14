using SwitchBoard.Kernel;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Internal.Posture;

namespace SwitchBoard.Machine.MacOS.Tampering;

// /etc is a link. Use the real directory so every component passes O_NOFOLLOW_ANY.
internal sealed class NameResolutionSource(
    IRunningMacOsVersionProvider versionProvider,
    string hostsFile = "/private/etc/hosts",
    string resolverDirectory = "/private/etc/resolver")
    : WatchedSetSource(versionProvider, WatchedSet.NameResolution, "/private/etc/hosts, /private/etc/resolver")
{
    protected override UnitResult Read(WatchedMembers members, CancellationToken cancellationToken) =>
        WatchedFiles.ReadHosts(members, hostsFile)
            .Bind(() => WatchedFiles.ReadFolder(members, resolverDirectory, "resolver", string.Empty, cancellationToken,
                skipLinks: false, recordLinks: true));
}
