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
/// Verified on macOS 27.0.1, as a standard account in a login session: the file is there, is read through no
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
internal sealed class AutomaticUpdatesSource : IProtectionSource
{
    internal const string PreferencesFile = "/Library/Preferences/com.apple.SoftwareUpdate.plist";

    private static readonly (Protection Protection, string Key)[] Switches =
    [
        (Protection.AutomaticUpdateCheck, "AutomaticCheckEnabled"),
        (Protection.AutomaticUpdateDownload, "AutomaticDownload"),
        (Protection.AutomaticSystemUpdates, "AutomaticallyInstallMacOSUpdates"),
        (Protection.AutomaticConfigurationData, "ConfigDataInstall"),
        (Protection.AutomaticCriticalUpdates, "CriticalUpdateInstall"),
    ];

    private readonly PropertyListFile _files;
    private readonly string _file;

    public AutomaticUpdatesSource(PropertyListFile files, string file)
    {
        _files = files;
        _file = file;
        Answers = [.. Switches.Select(entry => new SourcedProtection(entry.Protection, file))];
    }

    public string Name => "the automatic update switches";

    public IReadOnlyList<SourcedProtection> Answers { get; }

    public VerifiedVersions VerifiedOn { get; } = VerifiedVersions.Of("27.0.1", "27.0.1");

    public IReadOnlyList<Reading> Read(DateTimeOffset at) => SourceReadings.WhereItsCallsAre(Answers, at, () => Stated(at));

    private IReadOnlyList<Reading> Stated(DateTimeOffset at)
    {
        var read = _files.ReadDictionary(_file);
        if (read.IsFailure)
        {
            return read.Error.NotRead(Answers, at);
        }

        var preferences = read.Value;
        return [.. Switches.Select(entry => Read(preferences, new SourcedProtection(entry.Protection, _file), entry.Key, at))];
    }

    // A key that is not there is not read as either way: the file has said nothing, and a default nobody read
    // is not taken for a setting.
    private static Reading Read(PropertyListDictionary preferences, SourcedProtection protection, string key, DateTimeOffset at) => preferences[key] switch
    {
        null => SourceReadings.NotStated(key).NotRead(protection, at),
        PropertyListBoolean { Value: var on } => Reading.Switched(protection.Protection, on, protection.Source, at, $"{key} is {(on ? "true" : "false")} in the file."),
        _ => SourceReadings.NotOfItsKind(key, "a boolean").NotRead(protection, at),
    };
}
