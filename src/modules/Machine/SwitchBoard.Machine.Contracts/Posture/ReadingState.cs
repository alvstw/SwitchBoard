namespace SwitchBoard.Machine.Contracts.Posture;

/// <summary>What one reading of a protection says.</summary>
public enum ReadingState
{
    /// <summary>
    /// Its source could not be read, or was not asked. It is never taken for on and never for off: the reading
    /// says why in <see cref="NotReadReason"/> and in its detail.
    /// </summary>
    NotRead = 0,

    On = 1,

    Off = 2,

    /// <summary>The protection is not a switch: a version was read, and the reading holds it.</summary>
    Version = 3,

    /// <summary>The protection is not a switch: who belongs to it was read, and the reading holds how many.</summary>
    Members = 4,
}
