using SwitchBoard.Machine.Contracts.Posture;

namespace SwitchBoard.Machine.Domain.Posture;

/// <summary>
/// This Mac's posture: every protection's latest reading, and when they were taken together. It always holds
/// every protection there is, each exactly once, so nothing that reads it has to ask whether one is missing.
/// </summary>
public sealed record MachinePosture
{
    private MachinePosture(DateTimeOffset asOf, IReadOnlyList<Reading> readings)
    {
        AsOf = asOf;
        Readings = readings;
    }

    public DateTimeOffset AsOf { get; }

    /// <summary>One reading for each protection, in the order a person reads them.</summary>
    public IReadOnlyList<Reading> Readings { get; }

    /// <summary>
    /// Posture from the readings that were taken. A protection that nothing read is in it all the same, as not
    /// read: left out, it would look like nothing to worry about. Two readings of one protection are a mistake
    /// in how the program is put together.
    /// </summary>
    public static MachinePosture From(DateTimeOffset asOf, IEnumerable<Reading> readings)
    {
        ArgumentNullException.ThrowIfNull(readings);

        var taken = new Dictionary<Protection, Reading>();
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

    public Reading Of(Protection protection) => Readings.Single(reading => reading.Protection == protection);

    /// <summary>How many protections stand one way: how many are protected, exposed, unverified, not judged, or not read.</summary>
    // SECURITY INVARIANT: what is protected is counted by how a reading stands, here and by whoever counts
    // elsewhere, and an unverified reading does not stand protected. So no count of what is protected includes
    // one, whatever its switch says.
    public int Count(ReadingStanding standing) => Readings.Count(reading => reading.Standing == standing);

    private static Reading Unread(Protection protection, DateTimeOffset at) =>
        Reading.NotRead(protection, NotReadReason.NoSource, "none", at, "Nothing in this program reads it.");
}
