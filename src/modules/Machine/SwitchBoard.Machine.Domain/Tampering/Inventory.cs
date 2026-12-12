using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Domain.Posture;

namespace SwitchBoard.Machine.Domain.Tampering;

/// <summary>
/// Complete reading of all 8 watched persistence and trust sets together with their canonical SHA-256 digest.
/// </summary>
public sealed record Inventory
{
    private Inventory(DateTimeOffset asOf, MacOSVersion? runningOn, IReadOnlyList<SetReading> readings)
    {
        AsOf = asOf;
        RunningOn = runningOn;
        Readings = readings;
        Digest = DigestOf(readings);
    }

    public DateTimeOffset AsOf { get; }

    public MacOSVersion? RunningOn { get; }

    public IReadOnlyList<SetReading> Readings { get; }

    public Fingerprint Digest { get; }

    public static Inventory From(DateTimeOffset asOf, MacOSVersion? runningOn, IEnumerable<SetReading> readings)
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

    // SECURITY INVARIANT: PRES-MACHINE-READERS
    // Exact big-endian SHA-256 digest over each watched set in order, read state / member count,
    // length-prefixed UTF-8 member identity, and raw 32-byte member fingerprint.
    private static Fingerprint DigestOf(IReadOnlyList<SetReading> readings)
    {
        using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

        foreach (var reading in readings)
        {
            WriteInt32(digest, (int)reading.Set);
            WriteInt32(digest, reading.IsRead ? reading.Members.Count : -1);
            foreach (var member in reading.Members)
            {
                var identity = Encoding.UTF8.GetBytes(member.Identity.Value);
                WriteInt32(digest, identity.Length);
                digest.AppendData(identity);
                digest.AppendData(Convert.FromHexString(member.Fingerprint.Value));
            }
        }

        return Fingerprint.Create(Convert.ToHexStringLower(digest.GetHashAndReset())).Value;
    }

    private static void WriteInt32(IncrementalHash digest, int value)
    {
        Span<byte> number = stackalloc byte[sizeof(int)];
        BinaryPrimitives.WriteInt32BigEndian(number, value);
        digest.AppendData(number);
    }

    private static SetReading Unread(WatchedSet set, DateTimeOffset at) =>
        SetReading.NotRead(set, NotReadReason.NoSource, "none", at, "Nothing in this program reads it.");
}
