using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Domain.Posture;

namespace SwitchBoard.Machine.Domain.Tampering;

/// <summary>
/// One reading of one watched persistence or trust set at a point in time.
/// </summary>
public sealed record SetReading
{
    private readonly string _said;

    private SetReading(
        WatchedSet set,
        IReadOnlyList<WatchedMember> members,
        string source,
        DateTimeOffset at,
        string said,
        NotReadReason? notReadBecause,
        VerifiedVersions? verifiedOn = null,
        MacOSVersion? takenOn = null)
    {
        Set = set;
        Members = members;
        Source = Words.Clean(source, TamperingLimits.MaxSourceLength);
        At = at;
        NotReadBecause = notReadBecause;
        VerifiedOn = verifiedOn;
        _said = Words.Clean(said, TamperingLimits.MaxDetailLength);

        Verified = verifiedOn is not null && verifiedOn.Covers(takenOn);
        Detail = Verified || verifiedOn is null || !IsRead
            ? _said
            : Words.Clean($"{UnverifiedPrefix(takenOn, verifiedOn)} {_said}", TamperingLimits.MaxDetailLength);
    }

    public WatchedSet Set { get; }

    public bool IsRead => NotReadBecause is null;

    public IReadOnlyList<WatchedMember> Members { get; }

    public string Source { get; }

    public DateTimeOffset At { get; }

    public string Detail { get; }

    public NotReadReason? NotReadBecause { get; }

    public bool Verified { get; }

    public VerifiedVersions? VerifiedOn { get; }

    public static SetReading Of(WatchedSet set, IReadOnlyList<WatchedMember> members, string source, DateTimeOffset at, string detail)
    {
        ArgumentNullException.ThrowIfNull(members);
        ThrowIfNoSet(set);

        if (members.Count > TamperingLimits.MostMembers)
        {
            throw new ArgumentException($"A reading holds {TamperingLimits.MostMembers} members at most; {members.Count} were given.", nameof(members));
        }

        var ordered = members
            .OrderBy(static member => member.Identity)
            .Select(static member =>
            {
                if (member.Detail is null)
                {
                    return member;
                }

                var cleaned = Words.Clean(member.Detail, TamperingLimits.MaxDetailLength);
                return member with { Detail = cleaned.Length == 0 ? null : cleaned };
            })
            .ToList();
        for (var index = 1; index < ordered.Count; index++)
        {
            if (ordered[index].Identity.CompareTo(ordered[index - 1].Identity) == 0)
            {
                throw new ArgumentException("Two members of one reading have one identity, and could not be told apart.", nameof(members));
            }
        }

        return new SetReading(set, ordered, source, at, detail, notReadBecause: null);
    }

    // SECURITY INVARIANT: PRES-MACHINE-READERS
    // A set that cannot be read carries no prior members.
    public static SetReading NotRead(WatchedSet set, NotReadReason why, string source, DateTimeOffset at, string detail)
    {
        ThrowIfNoSet(set);

        return Enum.IsDefined(why)
            ? new SetReading(set, [], source, at, detail, why)
            : throw new ArgumentOutOfRangeException(nameof(why), why, "There is no such reason.");
    }

    public SetReading TakenOn(MacOSVersion? running, VerifiedVersions verifiedOn)
    {
        ArgumentNullException.ThrowIfNull(verifiedOn);

        return new SetReading(Set, Members, Source, At, _said, NotReadBecause, verifiedOn, running);
    }

    public override string ToString() => IsRead ? $"{Set}: {Members.Count} members" : $"{Set}: not read";

    private static void ThrowIfNoSet(WatchedSet set)
    {
        if (!Enum.IsDefined(set))
        {
            throw new ArgumentOutOfRangeException(nameof(set), set, "There is no such watched set.");
        }
    }

    private static string UnverifiedPrefix(MacOSVersion? takenOn, VerifiedVersions verifiedOn) => takenOn is not null
        ? $"Read on macOS {takenOn}, which its source was not verified on: it was verified on {verifiedOn}."
        : $"Read on a macOS whose version could not be told. Its source was verified on {verifiedOn}, and not on this.";
}
