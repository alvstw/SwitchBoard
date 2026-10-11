namespace SwitchBoard.Machine.Contracts.Posture;

/// <summary>
/// Which way a protection's switch means. "On" is good news for one protection and bad news for another, so
/// nothing that shows a reading may go by the word alone: it goes by <see cref="ReadingStanding"/>, which is
/// worked out from this.
/// </summary>
public enum ProtectionSense
{
    /// <summary>On is the protected way: system integrity protection, Gatekeeper, an automatic update.</summary>
    OnProtects = 1,

    /// <summary>On is the exposed way: a sharing service, automatic login, the guest account.</summary>
    OnExposes = 2,

    /// <summary>Not a switch. What is read of it is a version or who belongs to it, and that is told and not judged here.</summary>
    NotASwitch = 3,
}
