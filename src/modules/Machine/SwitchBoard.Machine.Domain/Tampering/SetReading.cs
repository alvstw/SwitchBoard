using CSharpFunctionalExtensions;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Domain.Posture;

namespace SwitchBoard.Machine.Domain.Tampering;

/// <summary>
/// One reading of one watched set: the members its source found at one instant, or that it could not be read,
/// and why. It cannot be a mixture: a set that was not read holds no member. And it is verified or it is not:
/// verified only when it was taken on a version of macOS its source was verified on.
/// </summary>
/// <remarks>A reading is an observation, and is kept in memory. Nothing is ever done to this Mac because of one.</remarks>
public sealed record SetReading
{
    // What its source said, cleaned and bounded, before anything is put in front of it.
    private readonly string _said;

    private SetReading(
        WatchedSet set,
        IReadOnlyList<Member> members,
        string source,
        DateTimeOffset at,
        string said,
        NotReadReason? notReadBecause,
        VerifiedVersions? verifiedOn = null,
        Maybe<MacOSVersion> takenOn = default)
    {
        Set = set;

        // SECURITY INVARIANT: a reading's members cannot be changed once it is made. They are copied, and held
        // where nothing that is handed them can add, remove, or replace one: an inventory's digest is of what its
        // readings hold, and what is approved is then what the digest was made of.
        Members = Array.AsReadOnly([.. members]);
        Source = Words.Clean(source, TamperingConsts.MaxSourceLength);
        At = at;
        NotReadBecause = notReadBecause;
        VerifiedOn = verifiedOn;
        _said = Words.Clean(said, TamperingConsts.MaxDetailLength);

        // SECURITY INVARIANT: a reading of a set is verified only on evidence, as a reading of a protection is:
        // the versions its source was verified on, and a running version that is one of them. A reading nobody
        // took from a source is not verified, and neither is one taken where the version could not be told.
        Verified = verifiedOn is not null && verifiedOn.Covers(takenOn);
        Detail = Verified || verifiedOn is null || !IsRead
            ? _said
            : Words.Clean($"{Unverified(takenOn, verifiedOn)} {_said}", TamperingConsts.MaxDetailLength);
    }

    public WatchedSet Set { get; }

    /// <summary>Whether its source read it. One that was not holds no member, and says why in <see cref="NotReadBecause"/>.</summary>
    public bool IsRead => NotReadBecause is null;

    /// <summary>What it holds, in the order of their identities. Empty for a set that was not read.</summary>
    public IReadOnlyList<Member> Members { get; }

    /// <summary>Where it was read from: a call's name, or a file's path.</summary>
    public string Source { get; }

    /// <summary>When it was read, or when reading it was tried.</summary>
    public DateTimeOffset At { get; }

    /// <summary>
    /// A few words on what was found. Of something read on a version of macOS its source was not verified on, it
    /// says that first. What was not read says why, and nothing is put in front of that.
    /// </summary>
    public string Detail { get; }

    /// <summary>Why it was not read. Null for a set that was.</summary>
    public NotReadReason? NotReadBecause { get; }

    /// <summary>Whether it was taken on a version of macOS its source was verified on. No, until whoever takes it says where it was taken.</summary>
    public bool Verified { get; }

    /// <summary>The versions of macOS its source was verified on. Null for a reading nobody took from a source.</summary>
    public VerifiedVersions? VerifiedOn { get; }

    /// <summary>
    /// The set was read, and holds these members. More than <see cref="TamperingConsts.MostMembers"/> is more than a
    /// reading holds, and two members under one identity cannot be told apart: whoever read them says the set was
    /// not read, and why, rather than hand over either.
    /// </summary>
    public static SetReading Of(WatchedSet set, IReadOnlyList<Member> members, string source, DateTimeOffset at, string detail)
    {
        ArgumentNullException.ThrowIfNull(members);
        ThrowIfNoSet(set);

        if (members.Count > TamperingConsts.MostMembers)
        {
            throw new ArgumentException($"A reading holds {TamperingConsts.MostMembers} members at most; {members.Count} were given.", nameof(members));
        }

        var ordered = members.OrderBy(member => member.Identity).ToList();
        for (var index = 1; index < ordered.Count; index++)
        {
            if (ordered[index].Identity.CompareTo(ordered[index - 1].Identity) == 0)
            {
                throw new ArgumentException("Two members of one reading have one identity, and could not be told apart.", nameof(members));
            }
        }

        return new SetReading(set, ordered, source, at, detail, notReadBecause: null);
    }

    // SECURITY INVARIANT: a set that cannot be read is not read. It holds no member, so that nothing it held the
    // last time is taken for what it holds now.
    public static SetReading NotRead(WatchedSet set, NotReadReason why, string source, DateTimeOffset at, string detail)
    {
        ThrowIfNoSet(set);

        return Enum.IsDefined(why)
            ? new SetReading(set, [], source, at, detail, why)
            : throw new ArgumentOutOfRangeException(nameof(why), why, "There is no such reason.");
    }

    /// <summary>
    /// The same reading, as taken from its source on the macOS that is running: verified when that version is one
    /// the source was verified on, and unverified on any other and where the version could not be told.
    /// </summary>
    public SetReading TakenOn(Maybe<MacOSVersion> running, VerifiedVersions verifiedOn)
    {
        ArgumentNullException.ThrowIfNull(verifiedOn);

        return new SetReading(Set, Members, Source, At, _said, NotReadBecause, verifiedOn, running);
    }

    // A record would print every member it holds. A reading in a log line or an exception says which set, and
    // whether it was read.
    public override string ToString() => IsRead ? $"{Set}: {Members.Count} members" : $"{Set}: not read";

    private static void ThrowIfNoSet(WatchedSet set)
    {
        if (!Enum.IsDefined(set))
        {
            throw new ArgumentOutOfRangeException(nameof(set), set, "There is no such watched set.");
        }
    }

    // Said first, so that it is the source's own words that give way at the limit and never these.
    private static string Unverified(Maybe<MacOSVersion> takenOn, VerifiedVersions verifiedOn) => takenOn.TryGetValue(out var version)
        ? $"Read on macOS {version}, which its source was not verified on: it was verified on {verifiedOn}."
        : $"Read on a macOS whose version could not be told. Its source was verified on {verifiedOn}, and not on this.";
}
