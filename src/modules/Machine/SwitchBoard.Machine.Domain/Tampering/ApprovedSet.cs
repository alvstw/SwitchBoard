using CSharpFunctionalExtensions;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Domain.Posture;

namespace SwitchBoard.Machine.Domain.Tampering;

/// <summary>
/// What the owner approved of one watched set: its members as they were then, when, by whom, and on which macOS.
/// It is part of the baseline, and changes only when the set is approved again.
/// </summary>
public sealed record ApprovedSet
{
    internal ApprovedSet(ApprovedSetId id, WatchedSet set, DateTimeOffset at, Approver by, Maybe<MacOSVersion> on, IReadOnlyList<ApprovedMember> members)
    {
        Id = id;
        Set = set;
        At = at;
        By = by;
        On = on;
        Members = Array.AsReadOnly([.. members]);
    }

    /// <summary>The identity of this approval of the set, as the store keys it.</summary>
    public ApprovedSetId Id { get; }

    public WatchedSet Set { get; }

    /// <summary>When it was approved, to the millisecond.</summary>
    public DateTimeOffset At { get; }

    public Approver By { get; }

    /// <summary>The version of macOS this Mac ran when it was approved, or nothing when it could not be told.</summary>
    public Maybe<MacOSVersion> On { get; }

    /// <summary>The members that were approved, in the order of their identities, each identity once.</summary>
    public IReadOnlyList<ApprovedMember> Members { get; }

    // A record would print every member it holds, and those are a map of this Mac's weak places.
    public override string ToString() => $"{Set}: {Members.Count} members, approved at {At:O}";
}

/// <summary>One member as it was approved, under the identity the store keys it by.</summary>
public sealed record ApprovedMember(ApprovedMemberId Id, Member Member)
{
    public override string ToString() => $"an approved member, {Id}";
}

/// <summary>
/// An approved set as the store holds it, taken as it is: each value is whatever is there, or nothing where what
/// is there is of another kind. Whether a version is there at all is held apart from what it is, so that a
/// version that cannot be read is never taken for one that was not told.
/// </summary>
public sealed record StoredSet(string? Id, long? Set, DateTimeOffset? At, string? By, bool OnHeld, string? On);

/// <summary>An approved member as the store holds it, taken as it is, with the identity of the approval of the set it belongs to.</summary>
public sealed record StoredMember(string? Id, string? SetId, string? Identity, string? Fingerprint)
{
    // What the store holds is input, and its identity is a member's: neither is printed.
    public override string ToString() => "a member as the store holds it";
}
