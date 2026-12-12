using SwitchBoard.Machine.Contracts.Posture;

namespace SwitchBoard.Machine.Domain.Posture;

/// <summary>
/// Static facts about each of the 18 macOS security protections.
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

        // SECURITY INVARIANT: INV-POSTURE-CONSERVATIVE
        // For each of these, "on" is the exposed way. PostureReading.Standing uses Sense so none of them
        // is ever treated as Protected when switched on.
        Switch(Protection.RemoteLogin, "Remote Login", ProtectionSense.OnExposes),
        Switch(Protection.ScreenSharing, "Screen Sharing", ProtectionSense.OnExposes),
        Switch(Protection.RemoteManagement, "Remote Management", ProtectionSense.OnExposes),
        Switch(Protection.FileSharing, "File Sharing", ProtectionSense.OnExposes),
        Switch(Protection.RemoteAppleEvents, "Remote Apple Events", ProtectionSense.OnExposes),
        Switch(Protection.AutomaticLogin, "Automatic login", ProtectionSense.OnExposes),
        Switch(Protection.GuestAccount, "Guest account", ProtectionSense.OnExposes),
        Told(Protection.Administrators, "Administrators", ReadingState.Members),
    ];

    private static readonly IReadOnlyDictionary<Protection, ProtectionFacts> ByProtection =
        Known.ToDictionary(static facts => facts.Protection);

    private ProtectionFacts(Protection protection, string name, ProtectionSense sense, ReadingState? tells)
    {
        Protection = protection;
        Name = name;
        Sense = sense;
        Tells = tells;
    }

    public static IReadOnlyList<ProtectionFacts> All => Known;

    public Protection Protection { get; }

    public string Name { get; }

    public ProtectionSense Sense { get; }

    public ReadingState? Tells { get; }

    public bool IsSwitch => Sense != ProtectionSense.NotASwitch;

    public static ProtectionFacts Of(Protection protection) => ByProtection.TryGetValue(protection, out var facts)
        ? facts
        : throw new ArgumentOutOfRangeException(nameof(protection), protection, "There is no such protection.");

    private static ProtectionFacts Switch(Protection protection, string name, ProtectionSense sense) =>
        new(protection, name, sense, tells: null);

    private static ProtectionFacts Told(Protection protection, string name, ReadingState tells) =>
        new(protection, name, ProtectionSense.NotASwitch, tells);
}
