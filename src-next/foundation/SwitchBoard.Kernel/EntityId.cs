namespace SwitchBoard.Kernel;

/// <summary>
/// Creates RFC 9562 UUIDv7 aggregate identities from an explicit <see cref="TimeProvider"/>.
/// Never reads ambient system clocks.
/// </summary>
public static class EntityId
{
    public static Guid NewGuidV7(TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(clock);
        return Guid.CreateVersion7(clock.GetUtcNow());
    }

    public static Guid NewGuidV7(DateTimeOffset utcTimestamp) => Guid.CreateVersion7(utcTimestamp);
}
