namespace SwitchBoard.Platform.Domain.Audit;

/// <summary>
/// How far the audit trail reaches. Entries are counted in the order they were recorded, and only the oldest
/// are ever dropped, so the trail is always the newest run of what was recorded: of <see cref="Recorded"/>
/// entries the first <see cref="Dropped"/> are gone, and the rest are held.
/// </summary>
/// <param name="Recorded">How many entries have been recorded since the trail began.</param>
/// <param name="Dropped">How many of those the trail has dropped. It never goes down, and no restart resets it.</param>
/// <param name="OldestKeptAt">When the oldest entry the trail still holds occurred; nothing when it holds none.</param>
public readonly record struct AuditTrailExtent(long Recorded, long Dropped, DateTimeOffset? OldestKeptAt)
{
    /// <summary>How many entries the trail holds now.</summary>
    public long Held => Recorded - Dropped;
}
