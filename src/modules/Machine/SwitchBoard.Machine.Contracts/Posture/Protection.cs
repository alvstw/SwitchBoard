namespace SwitchBoard.Machine.Contracts.Posture;

/// <summary>
/// Something macOS has that guards this Mac, by SwitchBoard's own name for it. Most are switches: on or off.
/// Two are a version and one is a group, and of those a reading tells what is there without calling it on or
/// off. Never renumber one: a number that has been answered keeps its meaning.
/// </summary>
public enum Protection
{
    /// <summary>What keeps even root from changing the system's own files and processes.</summary>
    SystemIntegrityProtection = 1,

    /// <summary>The system is started from a read-only snapshot of its volume, and not from a volume that can be written.</summary>
    SealedSystemVolume = 2,

    /// <summary>The check macOS makes of a program before it first runs it.</summary>
    Gatekeeper = 3,

    /// <summary>The descriptions of known malware that macOS checks programs against. A version, not a switch.</summary>
    MalwareDefinitions = 4,

    /// <summary>The part of macOS that looks for known malware and removes it. A version, not a switch.</summary>
    MalwareRemover = 5,

    /// <summary>Whether macOS looks for updates by itself.</summary>
    AutomaticUpdateCheck = 6,

    /// <summary>Whether macOS downloads the updates it finds.</summary>
    AutomaticUpdateDownload = 7,

    /// <summary>Whether macOS installs updates of itself.</summary>
    AutomaticSystemUpdates = 8,

    /// <summary>Whether macOS installs new configuration data, the malware definitions among it, by itself.</summary>
    AutomaticConfigurationData = 9,

    /// <summary>Whether macOS installs critical updates, system data files and security updates, by itself.</summary>
    AutomaticCriticalUpdates = 10,

    /// <summary>Whether another machine may log in to this Mac over SSH. On means exposed.</summary>
    RemoteLogin = 11,

    /// <summary>Whether another machine may see and use this Mac's screen. On means exposed.</summary>
    ScreenSharing = 12,

    /// <summary>Whether another machine may manage this Mac with Apple's remote desktop. On means exposed.</summary>
    RemoteManagement = 13,

    /// <summary>Whether another machine may reach this Mac's shared folders. On means exposed.</summary>
    FileSharing = 14,

    /// <summary>Whether a program on another machine may send events to programs on this Mac. On means exposed.</summary>
    RemoteAppleEvents = 15,

    /// <summary>Whether this Mac logs an account in by itself when it starts. On means exposed.</summary>
    AutomaticLogin = 16,

    /// <summary>Whether anyone may use this Mac as a guest, without a password. On means exposed.</summary>
    GuestAccount = 17,

    /// <summary>Who administers this Mac: the accounts in its group of administrators. A group, not a switch.</summary>
    Administrators = 18,
}
