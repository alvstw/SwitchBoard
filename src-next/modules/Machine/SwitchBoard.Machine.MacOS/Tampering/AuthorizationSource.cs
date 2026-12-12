using SwitchBoard.Kernel;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Internal.Posture;
using SwitchBoard.Machine.MacOS.PropertyLists;

namespace SwitchBoard.Machine.MacOS.Tampering;

internal delegate Result<PropertyListDictionary> AuthorizationRightCall(string right);

internal sealed class AuthorizationSource(
    IRunningMacOsVersionProvider versionProvider,
    AuthorizationRightCall readRight,
    string sudoersDirectory)
    : WatchedSetSource(versionProvider, WatchedSet.Authorization, "Authorization Services rights, /private/etc/sudoers.d")
{
    private static readonly string[] Rights =
    [
        "system.privilege.admin",
        "system.login.console",
        "system.login.screensaver",
        "system.preferences",
        "system.preferences.security",
        "system.services.systemconfiguration.network",
        "com.apple.trust-settings.admin",
        "com.apple.SoftwareUpdate.modify-settings",
    ];

    internal AuthorizationSource(IRunningMacOsVersionProvider versionProvider)
        : this(versionProvider, SecurityFramework.ReadRight, "/private/etc/sudoers.d")
    {
    }

    protected override UnitResult Read(WatchedMembers members, CancellationToken cancellationToken)
    {
        foreach (var right in Rights)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var result = readRight(right).Bind(value => WatchedProperties.Add(members, $"right/{right}", value.Entries));
            if (result.IsFailure)
            {
                return result;
            }
        }

        return WatchedFiles.ReadFolder(members, sudoersDirectory, "sudoers.d", string.Empty, cancellationToken,
            skipLinks: false, whenRefused: UnreadableFile.Metadata);
    }
}
