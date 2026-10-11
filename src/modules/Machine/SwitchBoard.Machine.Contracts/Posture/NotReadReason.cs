namespace SwitchBoard.Machine.Contracts.Posture;

/// <summary>Why a protection was not read. The reading's detail says it in words.</summary>
public enum NotReadReason
{
    /// <summary>
    /// No longer given. It said that a source was not asked, because it was verified on other versions of macOS
    /// than the one this Mac runs, or the version could not be told. A source is now asked on every version,
    /// and what it reads on one it was not verified on is a reading marked unverified, not one that was not
    /// read. The name stays, with its number, because it is what the API has answered: nothing gives it, and
    /// nothing else may take its place. It says "builds" and meant versions.
    /// </summary>
    OutsideVerifiedBuilds = 1,

    /// <summary>macOS refused the account SwitchBoard runs as.</summary>
    Refused = 2,

    /// <summary>
    /// What it is read from is not there: a file, the folder a file would be in, a key in a file, a group, or,
    /// on a version of macOS that has moved on, a call or the library of one.
    /// </summary>
    NotThere = 3,

    /// <summary>
    /// What was read is not what the source held when it was verified: a file that is a link, is too large, or
    /// is no property list, a value of another kind, or an answer that cannot be told from the one a failure
    /// gives. It is refused, not guessed at.
    /// </summary>
    NotUnderstood = 4,

    /// <summary>The source did not answer within its deadline, or its last reading has still not come back.</summary>
    NoAnswerInTime = 5,

    /// <summary>The call failed, or reading it failed in a way that is a defect in SwitchBoard.</summary>
    Failed = 6,

    /// <summary>Nothing in this program reads it.</summary>
    NoSource = 7,
}
