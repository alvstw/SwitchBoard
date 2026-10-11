using SwitchBoard.Machine.Contracts.Posture;

namespace SwitchBoard.Machine.Domain.Posture;

/// <summary>
/// What is known of a protection before anything is read: its name in words, which way its switch means, and,
/// when it is not a switch, what a reading of it holds. Every protection there is has its facts here, and
/// nowhere else: a page, a command, and the API all take a protection's name and its sense from this.
/// </summary>
public sealed record ProtectionFacts
{
    private static readonly IReadOnlyList<ProtectionFacts> Known =
    [
        Switch(Protection.SystemIntegrityProtection, "System integrity protection", ProtectionSense.OnProtects),
        Switch(Protection.SealedSystemVolume, "Sealed system volume", ProtectionSense.OnProtects),
        Switch(Protection.Gatekeeper, "Gatekeeper", ProtectionSense.OnProtects),
        Told(Protection.MalwareDefinitions, "Malware definitions", ReadingState.Version),
        Told(Protection.MalwareRemover, "Malware remover", ReadingState.Version),
        Switch(Protection.AutomaticUpdateCheck, "Automatic check for updates", ProtectionSense.OnProtects),
        Switch(Protection.AutomaticUpdateDownload, "Automatic download of updates", ProtectionSense.OnProtects),
        Switch(Protection.AutomaticSystemUpdates, "Automatic installation of macOS updates", ProtectionSense.OnProtects),
        Switch(Protection.AutomaticConfigurationData, "Automatic installation of configuration data", ProtectionSense.OnProtects),
        Switch(Protection.AutomaticCriticalUpdates, "Automatic installation of critical updates", ProtectionSense.OnProtects),

        // SECURITY INVARIANT: for each of these, on is the exposed way. A sharing service that runs lets another
        // machine in, automatic login lets in whoever holds the Mac, and so does a guest account. Their sense
        // is said here once, and Reading.Standing goes by it, so that none of them is ever shown as a good "On".
        Switch(Protection.RemoteLogin, "Remote Login", ProtectionSense.OnExposes),
        Switch(Protection.ScreenSharing, "Screen Sharing", ProtectionSense.OnExposes),
        Switch(Protection.RemoteManagement, "Remote Management", ProtectionSense.OnExposes),
        Switch(Protection.FileSharing, "File Sharing", ProtectionSense.OnExposes),
        Switch(Protection.RemoteAppleEvents, "Remote Apple Events", ProtectionSense.OnExposes),
        Switch(Protection.AutomaticLogin, "Automatic login", ProtectionSense.OnExposes),
        Switch(Protection.GuestAccount, "Guest account", ProtectionSense.OnExposes),
        Told(Protection.Administrators, "Administrators", ReadingState.Members),
    ];

    private static readonly IReadOnlyDictionary<Protection, ProtectionFacts> ByProtection = Known.ToDictionary(facts => facts.Protection);

    private ProtectionFacts(Protection protection, string name, ProtectionSense sense, ReadingState? tells)
    {
        Protection = protection;
        Name = name;
        Sense = sense;
        Tells = tells;
    }

    /// <summary>Every protection there is, in the order a person reads them.</summary>
    public static IReadOnlyList<ProtectionFacts> All => Known;

    public Protection Protection { get; }

    /// <summary>SwitchBoard's name for it, in words. The one name it has, on a page, in a command, and in a document.</summary>
    public string Name { get; }

    public ProtectionSense Sense { get; }

    /// <summary>
    /// For a protection that is not a switch, what a reading of it holds: a version, or its members. Null for a
    /// switch, whose reading says on or off.
    /// </summary>
    public ReadingState? Tells { get; }

    public bool IsSwitch => Sense != ProtectionSense.NotASwitch;

    /// <summary>The facts of a protection. A number that is no protection is a defect in whoever asked.</summary>
    public static ProtectionFacts Of(Protection protection) => ByProtection.TryGetValue(protection, out var facts)
        ? facts
        : throw new ArgumentOutOfRangeException(nameof(protection), protection, "There is no such protection.");

    private static ProtectionFacts Switch(Protection protection, string name, ProtectionSense sense) => new(protection, name, sense, tells: null);

    private static ProtectionFacts Told(Protection protection, string name, ReadingState tells) => new(protection, name, ProtectionSense.NotASwitch, tells);
}
