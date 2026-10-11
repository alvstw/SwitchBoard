namespace SwitchBoard.Machine.Contracts.Posture;

/// <summary>
/// What a reading comes to for this Mac, whichever way its protection's switch means. This is what a page or a
/// command colours by, and what a count of what is protected counts. A sharing service that is on stands
/// exposed, and is never shown as something good. A switch read the right way on a version of macOS its source
/// was not verified on stands unverified, and is never shown or counted as protected. Never renumber or rename
/// one: a name that has been answered keeps its meaning.
/// </summary>
public enum ReadingStanding
{
    /// <summary>Nothing can be said: it was not read. Not read is neither protected nor exposed.</summary>
    NotRead = 0,

    /// <summary>The switch stands the way that protects, read on a version of macOS its source was verified on.</summary>
    Protected = 1,

    /// <summary>
    /// The switch stands the way that exposes. An exposure is shown wherever it is seen: this is how it stands
    /// on a version of macOS its source was not verified on as well, and the reading then says that it is
    /// unverified in <c>verified</c> and in its detail.
    /// </summary>
    Exposed = 2,

    /// <summary>Not a switch: a version, or who belongs to a group. It is told, and whether it is good is not decided here.</summary>
    NotJudged = 3,

    /// <summary>
    /// The switch was read as standing the way that protects, on a version of macOS its source was not verified
    /// on, or where the version could not be told. There a file, a key, or a call may mean something else than
    /// it did, so it is shown for what it is and is never counted or coloured as protected.
    /// </summary>
    Unverified = 4,
}
