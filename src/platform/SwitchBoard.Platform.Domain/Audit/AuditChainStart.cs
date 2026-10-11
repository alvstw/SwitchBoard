namespace SwitchBoard.Platform.Domain.Audit;

/// <summary>
/// Where the chain of the entries the trail still holds starts: the last entry it dropped. The trail drops only
/// its oldest entries, and keeps the link of the last one that went, so the oldest it holds can still be checked
/// against what stood before it.
/// </summary>
/// <param name="After">The number of the last entry the trail dropped; nought when it has dropped none.</param>
/// <param name="Link">The link that entry carried; <see cref="AuditLink.Origin"/> when it has dropped none.</param>
public sealed record AuditChainStart(long After, AuditLink Link)
{
    /// <summary>Where the chain of a trail that has dropped nothing starts: before its first entry.</summary>
    public static AuditChainStart OfTheWholeTrail { get; } = new(0, AuditLink.Origin);
}
