namespace SwitchBoard.Platform.Contracts.Audit;

/// <summary>
/// How the audit trail's chain is broken at the first entry that does not follow. Each entry carries a link made
/// from the link of the entry before it and from its own number and content, so each of these shows.
/// </summary>
public enum AuditBreakKind
{
    /// <summary>
    /// The entry's content does not match its link, and the link is the one the chain was made with: the entry
    /// after it follows from it, or it is the newest entry. What the entry says was changed after it was
    /// recorded. For the oldest entry the trail holds, it can also be what stands before it that was changed:
    /// the kept link of the last entry the trail dropped.
    /// </summary>
    Altered = 1,

    /// <summary>
    /// A number is missing: between two entries the trail holds, between the last it dropped and the oldest it
    /// holds, or after the newest it holds up to the last number the store gave. An entry was taken out.
    /// </summary>
    Removed = 2,

    /// <summary>
    /// The entry carries no link, or a link that does not follow from the entry before it and that the entry
    /// after it does not follow from: it is not the entry that was recorded at this place. It was put there, or
    /// moved there, by something that did not make the chain.
    /// </summary>
    ReorderedOrReplaced = 3,
}
