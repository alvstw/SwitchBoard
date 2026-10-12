using SwitchBoard.Machine.Contracts.Posture;

namespace SwitchBoard.Machine.Contracts.Tampering;

/// <summary>
/// Every watched set as it was last read, held against the baseline the owner approved.
/// </summary>
/// <param name="AsOf">When the sets were read together.</param>
/// <param name="Digest">
/// What was read, as a SHA-256: every set, whether it was read, and each member's identity and fingerprint.
/// Approving names it, so that what is approved is what was looked at.
/// </param>
/// <param name="ApprovedAt">When a set was last approved, or null when nothing has ever been.</param>
/// <param name="Sets">One for each watched set, in the order a person reads them.</param>
public sealed record TamperingDto(DateTimeOffset AsOf, string Digest, DateTimeOffset? ApprovedAt, IReadOnlyList<WatchedSetDto> Sets)
{
    // A record would print what it holds, and its members are a map of this Mac's weak places.
    public override string ToString() => $"{Sets.Count} watched sets, as of {AsOf:O}";
}

/// <param name="Set">Which set it is.</param>
/// <param name="State">What it comes to, held against the baseline.</param>
/// <param name="Source">Where it was read from: a call's name, or a file's path.</param>
/// <param name="At">When it was read, or when reading it was tried.</param>
/// <param name="Detail">A few words on what was found, or on why it was not read.</param>
/// <param name="NotReadBecause">Why it was not read. Null for a set that was.</param>
/// <param name="Verified">Whether it was read on a version of macOS its source was verified on.</param>
/// <param name="VerifiedOn">The versions of macOS its source was verified on, or null for a set nothing reads.</param>
/// <param name="Members">What it holds now, by identity, in order. Empty for a set that was not read.</param>
/// <param name="Approval">When it was approved, by whom, and on which macOS, or null when it never was.</param>
/// <param name="Changes">How it differs from what was approved, member by member. Empty unless the state is <see cref="SetState.Changed"/>.</param>
/// <param name="WithNewMacOS">
/// Whether the set changed and this Mac runs another version of macOS than it did when the set was approved, both
/// versions known. It says that the versions differ, and nothing more: it is no evidence that the update made the
/// change, and it never makes a change harmless. Every change in <paramref name="Changes"/> stands as one,
/// whatever this says.
/// </param>
public sealed record WatchedSetDto(
    WatchedSet Set,
    SetState State,
    string Source,
    DateTimeOffset At,
    string Detail,
    NotReadReason? NotReadBecause,
    bool Verified,
    string? VerifiedOn,
    IReadOnlyList<MemberDto> Members,
    SetApprovalDto? Approval,
    IReadOnlyList<MemberChangeDto> Changes,
    bool WithNewMacOS)
{
    public override string ToString() => $"{Set}: {State}, {Members.Count} members, {Changes.Count} changes";
}

/// <param name="Identity">What the member is, in words that survive an update of the file it came from.</param>
/// <param name="Fingerprint">What it is made of, as a SHA-256, so that a change shows without its content being kept.</param>
public sealed record MemberDto(string Identity, string Fingerprint)
{
    public override string ToString() => "a member of a watched set";
}

/// <param name="At">When the set was approved.</param>
/// <param name="By">Who approved it, as the audit trail names them.</param>
/// <param name="OnMacOS">The version of macOS this Mac ran then, or null when it could not be told.</param>
public sealed record SetApprovalDto(DateTimeOffset At, string By, string? OnMacOS);

/// <param name="Kind">Added, removed, or changed.</param>
/// <param name="Identity">The member's identity.</param>
/// <param name="Approved">Its fingerprint as approved, or null for one that was added.</param>
/// <param name="Now">Its fingerprint now, or null for one that was removed.</param>
public sealed record MemberChangeDto(MemberChangeKind Kind, string Identity, string? Approved, string? Now)
{
    public override string ToString() => $"a member {Kind.ToString().ToLowerInvariant()}";
}
