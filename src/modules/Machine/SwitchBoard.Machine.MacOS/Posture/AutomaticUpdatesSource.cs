using SwitchBoard.Kernel;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Internal.Posture;
using SwitchBoard.Machine.MacOS.PropertyLists;

namespace SwitchBoard.Machine.MacOS.Posture;

/// <summary>
/// The switches of automatic updating, as the preferences of macOS's software update hold them: one property
/// list, and one boolean key for each switch. A reading says what the file states for a key, and names the key.
/// </summary>
/// <remarks>
/// <para>
/// Verified on macOS 27.0.1 and re-verified on macOS 27.3.1, as a standard account in a login session: the file is there, is read through no
/// link, and states four of the five keys as booleans. The fifth, the check for updates, is not in it on that
/// Mac, and is then not read: what macOS does without the key is its own default.
/// </para>
/// <para>
/// What each key means is Apple's, from its device-management reference for the settings of this same name.
/// Apple withdrew those settings as something a profile sets in macOS 27, while the file still holds the
/// keys. That macOS 27 still acts on each of them was not seen: no switch was changed to find out.
/// </para>
/// <para>
/// A reading says what this one file states. Where a configuration profile manages a switch, macOS keeps what
/// the profile says in another place and goes by that, and that place is not read: on a managed Mac a switch
/// can read one way here and stand the other.
/// </para>
/// </remarks>
internal sealed class AutomaticUpdatesSource(
    IRunningMacOsVersionProvider versionProvider,
    PropertyListFile files,
    Protection protection,
    string file,
    string key)
    : ProtectionSource(versionProvider, protection, file)
{
    internal const string PreferencesFile = "/Library/Preferences/com.apple.SoftwareUpdate.plist";

    public override VerifiedVersions VerifiedOn { get; } = VerifiedVersions.Of("27", "27");

    protected override Result<PostureReading> Read(DateTimeOffset at)
    {
        var read = files.ReadDictionary(Source);
        if (read.IsFailure)
        {
            return read.Error;
        }

        // An absent key leaves the system default unknown.
        return read.Value[key] switch
        {
            null => SourceReadings.NotStated(key),
            PropertyListBoolean { Value: var on } => PostureReading.Switched(Protection, on, Source, at, $"{key} is {(on ? "true" : "false")} in the file."),
            _ => SourceReadings.NotOfItsKind(key, "a boolean"),
        };
    }
}
