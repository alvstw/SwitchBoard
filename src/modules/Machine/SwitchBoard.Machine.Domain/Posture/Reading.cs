using CSharpFunctionalExtensions;
using SwitchBoard.Machine.Contracts.Posture;

namespace SwitchBoard.Machine.Domain.Posture;

/// <summary>
/// One reading of one protection: what its source said at one instant, in a few words, and where that was read
/// from. A reading that exists is one of five things and cannot be a mixture: on, off, a version, the members
/// of a group, or not read with the reason why. And it is verified or it is not: verified only when it was
/// taken on a version of macOS its source was verified on.
/// </summary>
/// <remarks>
/// A reading is an observation, and is kept in memory. It is never an aggregate, and nothing is ever done to
/// this Mac because of one.
/// </remarks>
public sealed record Reading
{
    // What its source said, cleaned and bounded, before anything is put in front of it.
    private readonly string _said;

    // The macOS it was taken on, when whoever took it could tell.
    private readonly Maybe<MacOSVersion> _takenOn;

    private Reading(
        ProtectionFacts facts,
        ReadingState state,
        string source,
        DateTimeOffset at,
        string said,
        NotReadReason? notReadBecause = null,
        DataVersion? version = null,
        IReadOnlyList<AccountName>? members = null,
        VerifiedVersions? verifiedOn = null,
        Maybe<MacOSVersion> takenOn = default)
    {
        Facts = facts;
        State = state;
        Source = Words(source, PostureConsts.MaxSourceLength);
        At = at;
        NotReadBecause = notReadBecause;
        Version = version;
        Members = members ?? [];
        VerifiedOn = verifiedOn;
        _takenOn = takenOn;
        _said = Words(said, PostureConsts.MaxDetailLength);

        // SECURITY INVARIANT: a reading is verified only on evidence: the versions its source was verified on,
        // and a running version that is one of them. A reading nobody took is not verified, and neither is one
        // taken where the version could not be told. Nothing sets this but what is worked out here.
        Verified = verifiedOn is not null && verifiedOn.Covers(takenOn);
        Detail = Verified || verifiedOn is null || state == ReadingState.NotRead
            ? _said
            : Words($"{Unverified(takenOn, verifiedOn)} {_said}", PostureConsts.MaxDetailLength);
    }

    public Protection Protection => Facts.Protection;

    /// <summary>What is known of the protection without reading anything: its name, and which way its switch means.</summary>
    public ProtectionFacts Facts { get; }

    public ReadingState State { get; }

    /// <summary>Where it was read from: a call's name, or a file's path.</summary>
    public string Source { get; }

    /// <summary>When it was read, or when reading it was tried.</summary>
    public DateTimeOffset At { get; }

    /// <summary>
    /// A few words on what was found. Never the name of an account. Of something that was read on a version of
    /// macOS its source was not verified on, it says that first: which macOS that was, and which the source was
    /// verified on. What was not read says why it was not, and nothing is put in front of that.
    /// </summary>
    public string Detail { get; }

    /// <summary>Why it was not read. Null for every other state.</summary>
    public NotReadReason? NotReadBecause { get; }

    /// <summary>The version that was read. Null unless the state is <see cref="ReadingState.Version"/>.</summary>
    public DataVersion? Version { get; }

    /// <summary>Who belongs to it, in order. Empty unless the state is <see cref="ReadingState.Members"/>.</summary>
    public IReadOnlyList<AccountName> Members { get; }

    /// <summary>
    /// Whether it was taken on a version of macOS its source was verified on. No, until whoever takes it from its
    /// source says where it was taken: a reading is unverified unless it is shown to be otherwise.
    /// </summary>
    public bool Verified { get; }

    /// <summary>
    /// The versions of macOS its source was verified on, to be shown beside it. Null for a reading nobody took
    /// from a source, as that of a protection nothing reads.
    /// </summary>
    public VerifiedVersions? VerifiedOn { get; }

    // SECURITY INVARIANT: what a reading comes to is decided here, from which way the protection's switch means,
    // and nowhere else. A switch whose "on" exposes stands exposed when it is on. Not read is neither protected
    // nor exposed, and what is not a switch is told and not judged.
    //
    // An unverified reading never stands protected. On a version of macOS its source was not verified on, a file,
    // a key, or a call may mean something else than it did, so what would stand protected stands unverified:
    // whatever counts or colours by how a reading stands cannot take it for protected. An exposure is the other
    // way round: it is shown wherever it is seen, so what stands exposed stands exposed, verified or not.
    public ReadingStanding Standing => State switch
    {
        ReadingState.On => Facts.Sense == ProtectionSense.OnProtects ? ProtectedIfVerified : ReadingStanding.Exposed,
        ReadingState.Off => Facts.Sense == ProtectionSense.OnProtects ? ReadingStanding.Exposed : ProtectedIfVerified,
        ReadingState.Version or ReadingState.Members => ReadingStanding.NotJudged,
        _ => ReadingStanding.NotRead,
    };

    private ReadingStanding ProtectedIfVerified => Verified ? ReadingStanding.Protected : ReadingStanding.Unverified;

    /// <summary>A switch was read, and it is on or off. Only a protection that is a switch has such a reading.</summary>
    public static Reading Switched(Protection protection, bool on, string source, DateTimeOffset at, string detail)
    {
        var facts = ProtectionFacts.Of(protection);
        return facts.IsSwitch
            ? new Reading(facts, on ? ReadingState.On : ReadingState.Off, source, at, detail)
            : throw new ArgumentException($"{protection} is not a switch, so a reading of it cannot say on or off.", nameof(protection));
    }

    /// <summary>A version was read. Only a protection whose reading is a version has such a reading.</summary>
    public static Reading Versioned(Protection protection, DataVersion version, string source, DateTimeOffset at, string detail)
    {
        ArgumentNullException.ThrowIfNull(version);

        var facts = ProtectionFacts.Of(protection);
        return facts.Tells == ReadingState.Version
            ? new Reading(facts, ReadingState.Version, source, at, detail, version: version)
            : throw new ArgumentException($"A reading of {protection} is not a version.", nameof(protection));
    }

    /// <summary>
    /// Who belongs to a group was read. More than <see cref="PostureConsts.MostMembers"/> is more than a reading
    /// holds, and whoever read them says the group was not read.
    /// </summary>
    public static Reading OfMembers(Protection protection, IReadOnlyList<AccountName> members, string source, DateTimeOffset at, string detail)
    {
        ArgumentNullException.ThrowIfNull(members);

        var facts = ProtectionFacts.Of(protection);
        if (facts.Tells != ReadingState.Members)
        {
            throw new ArgumentException($"A reading of {protection} is not the members of a group.", nameof(protection));
        }

        return members.Count <= PostureConsts.MostMembers
            ? new Reading(facts, ReadingState.Members, source, at, detail, members: [.. members.Order()])
            : throw new ArgumentException($"A reading holds {PostureConsts.MostMembers} members at most; {members.Count} were given.", nameof(members));
    }

    // SECURITY INVARIANT: a source that cannot be read is not read. It is never taken for on and never for off,
    // whatever it said the last time: this is the one reading there is for it, and it carries no state but that.
    public static Reading NotRead(Protection protection, NotReadReason why, string source, DateTimeOffset at, string detail) =>
        Enum.IsDefined(why)
            ? new Reading(ProtectionFacts.Of(protection), ReadingState.NotRead, source, at, detail, notReadBecause: why)
            : throw new ArgumentOutOfRangeException(nameof(why), why, "There is no such reason.");

    /// <summary>
    /// The same reading, as taken from its source on the macOS that is running. It is verified when that version
    /// is one the source was verified on, and unverified on any other and where the version could not be told.
    /// Whoever asks a source takes each reading it answers with this, and so says the one thing a source cannot
    /// know of its own reading.
    /// </summary>
    /// <param name="running">The version of macOS that is running, or nothing when it could not be told.</param>
    /// <param name="verifiedOn">The versions of macOS the source was verified on.</param>
    public Reading TakenOn(Maybe<MacOSVersion> running, VerifiedVersions verifiedOn)
    {
        ArgumentNullException.ThrowIfNull(verifiedOn);

        return new Reading(Facts, State, Source, At, _said, NotReadBecause, Version, Members, verifiedOn, running);
    }

    // A record would print everything it holds, the names of the members among it. A reading that ends up in a
    // log line or an exception says which protection and what state, and never who.
    public override string ToString() => $"{Protection}: {State}";

    // Said first, so that it is the source's own words that give way at the limit and never these.
    private static string Unverified(Maybe<MacOSVersion> takenOn, VerifiedVersions verifiedOn) => takenOn.TryGetValue(out var version)
        ? $"Read on macOS {version}, which its source was not verified on: it was verified on {verifiedOn}."
        : $"Read on a macOS whose version could not be told. Its source was verified on {verifiedOn}, and not on this.";

    // What a source says in words is written by SwitchBoard, with now and then a number this Mac gave. It is
    // still bounded and cleaned here, so that no reading can carry a line break or a control character to a
    // terminal or a page, whoever wrote the source.
    private static string Words(string text, int most)
    {
        ArgumentNullException.ThrowIfNull(text);

        var cleaned = string.Create(text.Length, text, static (span, original) =>
        {
            for (var index = 0; index < span.Length; index++)
            {
                span[index] = char.IsControl(original[index]) || char.IsSurrogate(original[index]) ? ' ' : original[index];
            }
        }).Trim();

        return cleaned.Length <= most ? cleaned : cleaned[..most];
    }
}
