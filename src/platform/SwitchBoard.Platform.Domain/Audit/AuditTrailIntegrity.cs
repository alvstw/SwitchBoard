using SwitchBoard.Platform.Contracts.Audit;

namespace SwitchBoard.Platform.Domain.Audit;

/// <summary>
/// What a walk along the trail found: that every entry it holds follows from the one before it, or the first
/// place where one does not. Later breaks are not looked for: past the first, nothing vouches for what follows.
/// </summary>
/// <param name="EntriesChecked">
/// How many entries were found to follow, counted from the oldest the trail holds: all of them when the trail
/// is intact, and those before the first break when it is not.
/// </param>
/// <param name="FirstBreak">The first place the chain does not hold; nothing when the trail is intact.</param>
public readonly record struct AuditTrailIntegrity(long EntriesChecked, AuditBreak? FirstBreak)
{
    public bool Intact => FirstBreak is null;
}

/// <summary>Where the chain is broken, and how.</summary>
/// <param name="Sequence">The number of the entry that does not follow, or the first number that is missing.</param>
/// <param name="Kind">What kind of break it is.</param>
public readonly record struct AuditBreak(long Sequence, AuditBreakKind Kind)
{
    /// <summary>What a break of this kind was found to be, as the part of a sentence that follows the entry's number.</summary>
    public string Meaning => Kind switch
    {
        AuditBreakKind.Altered => "what the entry says does not match the link it carries",
        AuditBreakKind.Removed => "the number is missing from the trail",
        AuditBreakKind.ReorderedOrReplaced => "the entry carries no link, or one that does not follow from the entry before it and that the entry after it does not follow from",
        _ => throw new InvalidOperationException($"A break of the audit trail's chain is of a kind that has no meaning: {Kind}."),
    };
}
