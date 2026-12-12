using SwitchBoard.Machine.Contracts.Posture;

namespace SwitchBoard.Machine.Domain.Posture;

/// <summary>
/// Complete macOS posture snapshot covering all 18 protections, filling unread entries as <see cref="ReadingState.NotRead"/>.
/// </summary>
public sealed record MachinePosture
{
    private MachinePosture(DateTimeOffset asOf, IReadOnlyList<PostureReading> readings)
    {
        AsOf = asOf;
        Readings = readings;
    }

    public DateTimeOffset AsOf { get; }

    public IReadOnlyList<PostureReading> Readings { get; }

    public static MachinePosture From(DateTimeOffset asOf, IEnumerable<PostureReading> readings)
    {
        ArgumentNullException.ThrowIfNull(readings);

        var taken = new Dictionary<Protection, PostureReading>();
        foreach (var reading in readings)
        {
            if (!taken.TryAdd(reading.Protection, reading))
            {
                throw new ArgumentException($"Two readings were given for {reading.Protection}. A protection has one source.", nameof(readings));
            }
        }

        return new MachinePosture(
            asOf,
            [.. ProtectionFacts.All.Select(facts => taken.GetValueOrDefault(facts.Protection) ?? Unread(facts.Protection, asOf))]);
    }

    public PostureReading Of(Protection protection) => Readings.Single(reading => reading.Protection == protection);

    // SECURITY INVARIANT: INV-POSTURE-CONSERVATIVE
    // Counts go solely by ReadingStanding so Unverified and NotRead never count as Protected.
    public int Count(ReadingStanding standing) => Readings.Count(reading => reading.Standing == standing);

    public IReadOnlyList<Protection> ExposedProtections() =>
        [.. Readings.Where(static reading => reading.Standing == ReadingStanding.Exposed).Select(static reading => reading.Protection)];

    private static PostureReading Unread(Protection protection, DateTimeOffset at) =>
        PostureReading.NotRead(protection, NotReadReason.NoSource, "none", at, "Nothing in this program reads it.");
}
