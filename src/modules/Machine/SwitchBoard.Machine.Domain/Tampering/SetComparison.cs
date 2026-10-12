using CSharpFunctionalExtensions;
using SwitchBoard.Machine.Contracts.Tampering;

namespace SwitchBoard.Machine.Domain.Tampering;

/// <summary>One watched set as it was last read, held against what was approved of it.</summary>
public sealed record SetComparison
{
    internal SetComparison(SetReading reading, SetState state, Maybe<ApprovedSet> approval, IReadOnlyList<MemberChange> changes, bool withNewMacOS)
    {
        Reading = reading;
        State = state;
        Approval = approval;
        Changes = changes;
        WithNewMacOS = withNewMacOS;
    }

    public SetReading Reading { get; }

    public SetState State { get; }

    /// <summary>What was approved of the set, or nothing when it never was.</summary>
    public Maybe<ApprovedSet> Approval { get; }

    /// <summary>How it differs from what was approved, in the order of the members' identities. Empty unless it changed.</summary>
    public IReadOnlyList<MemberChange> Changes { get; }

    /// <summary>
    /// Whether it changed, and this Mac runs another version of macOS than it did when the set was approved,
    /// both versions known. It says that the versions differ, and nothing more: it is no evidence that the
    /// update made the change, and the state and the changes are what they would be without it.
    /// </summary>
    public bool WithNewMacOS { get; }

    public override string ToString() => $"{Reading.Set}: {State}, {Changes.Count} changes";
}

/// <summary>
/// One member that differs from what was approved: added, removed, or under the same identity made of something
/// else. Of a member that was added nothing was approved, and of one that was removed nothing is there now.
/// </summary>
public sealed record MemberChange(MemberChangeKind Kind, MemberIdentity Identity, Fingerprint? Approved, Fingerprint? Now)
{
    public override string ToString() => $"a member {Kind.ToString().ToLowerInvariant()}";
}
