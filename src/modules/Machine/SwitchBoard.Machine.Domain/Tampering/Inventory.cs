using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using CSharpFunctionalExtensions;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Domain.Posture;

namespace SwitchBoard.Machine.Domain.Tampering;

/// <summary>
/// Every watched set's latest reading, when they were taken together, and on which macOS. It always holds every
/// set there is, each exactly once, so nothing that reads it has to ask whether one is missing.
/// </summary>
public sealed record Inventory
{
    private Inventory(DateTimeOffset asOf, Maybe<MacOSVersion> runningOn, IReadOnlyList<SetReading> readings)
    {
        AsOf = asOf;
        RunningOn = runningOn;
        Readings = Array.AsReadOnly([.. readings]);
        Digest = DigestOf(Readings);
    }

    public DateTimeOffset AsOf { get; }

    /// <summary>The version of macOS the sets were read on, or nothing when it could not be told.</summary>
    public Maybe<MacOSVersion> RunningOn { get; }

    /// <summary>One reading for each set, in the order a person reads them.</summary>
    public IReadOnlyList<SetReading> Readings { get; }

    /// <summary>What was read, as a SHA-256 in lowercase hexadecimal. An approval names it.</summary>
    public string Digest { get; }

    /// <summary>
    /// The inventory from the readings that were taken. A set that nothing read is in it all the same, as not read:
    /// left out, it would look like nothing had changed. Two readings of one set are a mistake in how the program
    /// is put together.
    /// </summary>
    public static Inventory From(DateTimeOffset asOf, Maybe<MacOSVersion> runningOn, IEnumerable<SetReading> readings)
    {
        ArgumentNullException.ThrowIfNull(readings);

        var taken = new Dictionary<WatchedSet, SetReading>();
        foreach (var reading in readings)
        {
            if (!taken.TryAdd(reading.Set, reading))
            {
                throw new ArgumentException($"Two readings were given for {reading.Set}. A watched set has one source.", nameof(readings));
            }
        }

        return new Inventory(
            asOf,
            runningOn,
            [.. Enum.GetValues<WatchedSet>().Order().Select(set => taken.GetValueOrDefault(set) ?? Unread(set, asOf))]);
    }

    public SetReading Of(WatchedSet set) => Readings.Single(reading => reading.Set == set);

    public override string ToString() => $"An inventory of {Readings.Count} watched sets, as of {AsOf:O}";

    // SECURITY INVARIANT: the digest is of everything an approval would take, and of nothing else: each set in
    // order, whether it was read, and every member's identity and fingerprint, each written with its length so
    // that no two inventories are written the same. An inventory that differs in any of these has another digest,
    // and an approval that names the one it was shown is refused. When it was read, and how a reading stands, an
    // approval does not take, and they are not in it: reading the same sets again does not make what was looked at
    // stale.
    private static string DigestOf(IReadOnlyList<SetReading> readings)
    {
        using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

        foreach (var reading in readings)
        {
            Write(digest, (int)reading.Set);
            Write(digest, reading.IsRead ? reading.Members.Count : -1);
            foreach (var member in reading.Members)
            {
                var identity = Encoding.UTF8.GetBytes(member.Identity.Value);
                Write(digest, identity.Length);
                digest.AppendData(identity);
                digest.AppendData(Convert.FromHexString(member.Fingerprint.Value));
            }
        }

        return Convert.ToHexStringLower(digest.GetHashAndReset());
    }

    private static void Write(IncrementalHash digest, int value)
    {
        Span<byte> number = stackalloc byte[sizeof(int)];
        BinaryPrimitives.WriteInt32BigEndian(number, value);
        digest.AppendData(number);
    }

    private static SetReading Unread(WatchedSet set, DateTimeOffset at) =>
        SetReading.NotRead(set, NotReadReason.NoSource, "none", at, "Nothing in this program reads it.");
}
