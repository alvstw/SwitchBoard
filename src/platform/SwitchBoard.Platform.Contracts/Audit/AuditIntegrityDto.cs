namespace SwitchBoard.Platform.Contracts.Audit;

/// <summary>
/// What one verification of the audit trail found. Verifying walks the trail once, from the oldest entry it
/// holds, and makes every link again.
/// </summary>
/// <remarks>
/// An intact chain shows that nothing changed, removed, or moved an entry without making the links again.
/// Whoever can write the store can make them again, and the trail then verifies.
/// </remarks>
/// <param name="Intact">Whether every entry the trail holds followed from the one before it.</param>
/// <param name="AsOf">When this verification was reached. An entry recorded since is not covered by it.</param>
/// <param name="EntriesChecked">
/// How many entries were found to follow, counted from the oldest the trail holds: all of them when it is
/// intact, and those before the first break when it is not.
/// </param>
/// <param name="FirstBreak">The first place the chain does not hold; <c>null</c> when it is intact.</param>
public sealed record AuditIntegrityDto(bool Intact, DateTimeOffset AsOf, long EntriesChecked, AuditBreakDto? FirstBreak);

/// <summary>Where the chain is broken, and how.</summary>
/// <param name="Sequence">The number of the entry that does not follow, or the first number that is missing.</param>
/// <param name="Kind">What kind of break it is.</param>
public sealed record AuditBreakDto(long Sequence, AuditBreakKind Kind);
