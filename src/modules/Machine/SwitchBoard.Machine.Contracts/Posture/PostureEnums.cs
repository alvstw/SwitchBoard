namespace SwitchBoard.Machine.Contracts.Posture;

/// <summary>
/// Something macOS has that guards this Mac, by SwitchBoard's own name for it.
/// Persisted/answered values are frozen and must never be renumbered.
/// </summary>
public enum Protection
{
    SystemIntegrityProtection = 1,
    SealedSystemVolume = 2,
    Gatekeeper = 3,
    MalwareDefinitions = 4,
    MalwareRemover = 5,
    AutomaticUpdateCheck = 6,
    AutomaticUpdateDownload = 7,
    AutomaticSystemUpdates = 8,
    AutomaticConfigurationData = 9,
    AutomaticCriticalUpdates = 10,
    RemoteLogin = 11,
    ScreenSharing = 12,
    RemoteManagement = 13,
    FileSharing = 14,
    RemoteAppleEvents = 15,
    AutomaticLogin = 16,
    GuestAccount = 17,
    Administrators = 18,
}

public enum ProtectionSense
{
    OnProtects = 1,
    OnExposes = 2,
    NotASwitch = 3,
}

public enum ReadingState
{
    NotRead = 0,
    On = 1,
    Off = 2,
    Version = 3,
    Members = 4,
}

public enum ReadingStanding
{
    NotRead = 0,
    Protected = 1,
    Exposed = 2,
    NotJudged = 3,
    Unverified = 4,
}

public enum NotReadReason
{
    OutsideVerifiedBuilds = 1,
    Refused = 2,
    NotThere = 3,
    NotUnderstood = 4,
    NoAnswerInTime = 5,
    Failed = 6,
    NoSource = 7,
}
