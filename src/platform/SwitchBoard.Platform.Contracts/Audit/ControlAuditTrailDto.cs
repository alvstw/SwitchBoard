namespace SwitchBoard.Platform.Contracts.Audit;

/// <summary>
/// The audit trail as it is read: its most recent entries, and how far back it reaches. The trail keeps a
/// window and a cap, and drops its oldest entries to stay within them; it never does so without saying.
/// </summary>
/// <param name="Entries">The most recent entries, newest first.</param>
/// <param name="Dropped">How many entries the trail has dropped since it began. It never goes down.</param>
/// <param name="OldestKeptAt">When the oldest entry the trail still holds occurred; <c>null</c> when it holds none.</param>
/// <param name="Integrity">
/// What the last verification of the trail's chain found, and when; <c>null</c> until the program that answers
/// has reached one. It is not made for the answer: it is as old as it says.
/// </param>
public sealed record ControlAuditTrailDto(
    IReadOnlyList<ControlAuditEntryDto> Entries,
    long Dropped,
    DateTimeOffset? OldestKeptAt,
    AuditIntegrityDto? Integrity);
