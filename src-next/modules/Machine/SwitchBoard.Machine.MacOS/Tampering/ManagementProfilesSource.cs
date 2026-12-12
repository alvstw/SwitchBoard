using System.Text;
using SwitchBoard.Kernel;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Domain.Tampering;
using SwitchBoard.Machine.Internal.Posture;

namespace SwitchBoard.Machine.MacOS.Tampering;

// These are the public markers and resulting preferences. They do not enumerate the private profile store.
internal sealed class ManagementProfilesSource(
    IRunningMacOsVersionProvider versionProvider,
    string profilesDirectory = "/private/var/db/ConfigurationProfiles",
    string managedPreferences = "/Library/Managed Preferences")
    : WatchedSetSource(versionProvider, WatchedSet.ManagementProfiles,
        "ConfigurationProfiles installation marker and Settings, /Library/Managed Preferences")
{
    protected override UnitResult Read(WatchedMembers members, CancellationToken cancellationToken)
    {
        UnitResult ReadUser(string folder)
        {
            // Keep account names out of the inventory while distinguishing identical file names across users.
            var user = Fingerprint.Of(Encoding.UTF8.GetBytes(Path.GetFileName(folder)));
            return WatchedFiles.ReadFolder(members, folder, $"user/{user.Value}", ".plist", cancellationToken,
                required: true, skipLinks: false);
        }

        return WatchedFiles.ReadOptional(members, Path.Join(profilesDirectory, ".profilesAreInstalled"), ".profilesAreInstalled")
            .Bind(() => WatchedFiles.ReadFolder(members, Path.Join(profilesDirectory, "Settings"), "settings", string.Empty,
                cancellationToken, required: true, skipLinks: false))
            .Bind(() => WatchedFiles.ReadFolder(members, managedPreferences, "managed", ".plist", cancellationToken,
                skipLinks: false, readSubfolder: ReadUser));
    }
}
