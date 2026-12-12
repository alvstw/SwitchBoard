using SwitchBoard.Machine.Contracts.Posture;

namespace SwitchBoard.Machine.Domain.Posture;

/// <summary>
/// One reading of one macOS security protection at a point in time.
/// </summary>
public sealed record PostureReading
{
    private readonly string _said;

    private PostureReading(
        ProtectionFacts facts,
        ReadingState state,
        string source,
        DateTimeOffset at,
        string said,
        NotReadReason? notReadBecause = null,
        DataVersion? version = null,
        IReadOnlyList<AccountName>? members = null,
        VerifiedVersions? verifiedOn = null,
        MacOSVersion? takenOn = null)
    {
        Facts = facts;
        State = state;
        Source = Words.Clean(source, PostureLimits.MaxSourceLength);
        At = at;
        NotReadBecause = notReadBecause;
        Version = version;
        Members = members ?? [];
        VerifiedOn = verifiedOn;
        _said = Words.Clean(said, PostureLimits.MaxDetailLength);

        // SECURITY INVARIANT: INV-POSTURE-CONSERVATIVE
        // A reading is verified only on evidence: verifiedOn versions plus a running macOS version covered by them.
        Verified = verifiedOn is not null && verifiedOn.Covers(takenOn);
        Detail = Verified || verifiedOn is null || state == ReadingState.NotRead
            ? _said
            : Words.Clean($"{UnverifiedPrefix(takenOn, verifiedOn)} {_said}", PostureLimits.MaxDetailLength);
    }

    public Protection Protection => Facts.Protection;

    public ProtectionFacts Facts { get; }

    public ReadingState State { get; }

    public string Source { get; }

    public DateTimeOffset At { get; }

    public string Detail { get; }

    public NotReadReason? NotReadBecause { get; }

    public DataVersion? Version { get; }

    public IReadOnlyList<AccountName> Members { get; }

    public bool Verified { get; }

    public VerifiedVersions? VerifiedOn { get; }

    // SECURITY INVARIANT: INV-POSTURE-CONSERVATIVE
    // An unverified reading never stands Protected; an exposure stands Exposed whether verified or not.
    public ReadingStanding Standing => State switch
    {
        ReadingState.On => Facts.Sense == ProtectionSense.OnProtects ? ProtectedIfVerified : ReadingStanding.Exposed,
        ReadingState.Off => Facts.Sense == ProtectionSense.OnProtects ? ReadingStanding.Exposed : ProtectedIfVerified,
        ReadingState.Version or ReadingState.Members => ReadingStanding.NotJudged,
        _ => ReadingStanding.NotRead,
    };

    private ReadingStanding ProtectedIfVerified => Verified ? ReadingStanding.Protected : ReadingStanding.Unverified;

    public static PostureReading Switched(Protection protection, bool on, string source, DateTimeOffset at, string detail)
    {
        var facts = ProtectionFacts.Of(protection);
        return facts.IsSwitch
            ? new PostureReading(facts, on ? ReadingState.On : ReadingState.Off, source, at, detail)
            : throw new ArgumentException($"{protection} is not a switch, so a reading of it cannot say on or off.", nameof(protection));
    }

    public static PostureReading Versioned(Protection protection, DataVersion version, string source, DateTimeOffset at, string detail)
    {
        ArgumentNullException.ThrowIfNull(version);

        var facts = ProtectionFacts.Of(protection);
        return facts.Tells == ReadingState.Version
            ? new PostureReading(facts, ReadingState.Version, source, at, detail, version: version)
            : throw new ArgumentException($"A reading of {protection} is not a version.", nameof(protection));
    }

    public static PostureReading OfMembers(Protection protection, IReadOnlyList<AccountName> members, string source, DateTimeOffset at, string detail)
    {
        ArgumentNullException.ThrowIfNull(members);

        var facts = ProtectionFacts.Of(protection);
        if (facts.Tells != ReadingState.Members)
        {
            throw new ArgumentException($"A reading of {protection} is not the members of a group.", nameof(protection));
        }

        return members.Count <= PostureLimits.MostMembers
            ? new PostureReading(facts, ReadingState.Members, source, at, detail, members: [.. members.Order()])
            : throw new ArgumentException($"A reading holds {PostureLimits.MostMembers} members at most; {members.Count} were given.", nameof(members));
    }

    // SECURITY INVARIANT: INV-POSTURE-CONSERVATIVE
    // A source that cannot be read is NotRead and carries no prior on/off state.
    public static PostureReading NotRead(Protection protection, NotReadReason why, string source, DateTimeOffset at, string detail) =>
        Enum.IsDefined(why)
            ? new PostureReading(ProtectionFacts.Of(protection), ReadingState.NotRead, source, at, detail, notReadBecause: why)
            : throw new ArgumentOutOfRangeException(nameof(why), why, "There is no such reason.");

    public PostureReading TakenOn(MacOSVersion? running, VerifiedVersions verifiedOn)
    {
        ArgumentNullException.ThrowIfNull(verifiedOn);

        return new PostureReading(Facts, State, Source, At, _said, NotReadBecause, Version, Members, verifiedOn, running);
    }

    public override string ToString() => $"{Protection}: {State}";

    private static string UnverifiedPrefix(MacOSVersion? takenOn, VerifiedVersions verifiedOn) => takenOn is not null
        ? $"Read on macOS {takenOn}, which its source was not verified on: it was verified on {verifiedOn}."
        : $"Read on a macOS whose version could not be told. Its source was verified on {verifiedOn}, and not on this.";
}
