using SwitchBoard.Kernel;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Domain.Posture;

namespace SwitchBoard.Machine.Domain.Tampering;

/// <summary>
/// Five-way verification outcome against the privileged supervisor's pinned baseline anchor.
/// </summary>
public enum RootAnchorStatus
{
    Matches = 1,
    Mismatch = 2,
    Unavailable = 3,
    Missing = 4,
    BaselineInvalid = 5,
}

/// <summary>
/// UUIDv7 identity of an approved watched set within a <see cref="MachineBaseline"/>.
/// </summary>
public readonly record struct ApprovedSetId : IComparable<ApprovedSetId>
{
    private ApprovedSetId(Guid value) => Value = value;

    public Guid Value { get; }

    public static ApprovedSetId New(TimeProvider clock) => new(EntityId.NewGuidV7(clock));

    public static ApprovedSetId New(DateTimeOffset utcTimestamp) => new(EntityId.NewGuidV7(utcTimestamp));

    public static Result<ApprovedSetId> Create(Guid value) =>
        value == Guid.Empty
            ? new InvalidValueError("ApprovedSetId must not be empty.", nameof(value))
            : new ApprovedSetId(value);

    public int CompareTo(ApprovedSetId other) => Value.CompareTo(other.Value);

    public override string ToString() => Value.ToString("D");
}

/// <summary>
/// UUIDv7 identity of an approved member within an <see cref="ApprovedSet"/>.
/// </summary>
public readonly record struct ApprovedMemberId : IComparable<ApprovedMemberId>
{
    private ApprovedMemberId(Guid value) => Value = value;

    public Guid Value { get; }

    public static ApprovedMemberId New(TimeProvider clock) => new(EntityId.NewGuidV7(clock));

    public static ApprovedMemberId New(DateTimeOffset utcTimestamp) => new(EntityId.NewGuidV7(utcTimestamp));

    public static Result<ApprovedMemberId> Create(Guid value) =>
        value == Guid.Empty
            ? new InvalidValueError("ApprovedMemberId must not be empty.", nameof(value))
            : new ApprovedMemberId(value);

    public int CompareTo(ApprovedMemberId other) => Value.CompareTo(other.Value);

    public override string ToString() => Value.ToString("D");
}

/// <summary>
/// Bounded, cleaned name of the operator who approved a baseline.
/// </summary>
public sealed record Approver
{
    private Approver(string value) => Value = value;

    public string Value { get; }

    public static Result<Approver> Create(string? name)
    {
        var cleaned = Words.Clean(name ?? string.Empty, TamperingLimits.MaxApproverLength);
        return cleaned.Length > 0
            ? new Approver(cleaned)
            : new InvalidValueError("Whoever approves has a name.", nameof(name));
    }

    public override string ToString() => Value;
}

public sealed record ApprovedMember(ApprovedMemberId Id, WatchedMember Member)
{
    public override string ToString() => $"an approved member, {Id}";
}

public sealed record ApprovedSet(
    ApprovedSetId Id,
    WatchedSet Set,
    DateTimeOffset At,
    Approver By,
    MacOSVersion? On,
    IReadOnlyList<ApprovedMember> Members)
{
    public override string ToString() => $"{Set}: {Members.Count} members, approved at {At:O}";
}

public sealed record StoredSet(string? Id, long? Set, DateTimeOffset? At, string? By, string? On);

public sealed record StoredMember(string? Id, string? SetId, string? Identity, string? Fingerprint);

public sealed record MemberChange(
    MemberChangeKind Kind,
    MemberIdentity Identity,
    Fingerprint? Approved,
    Fingerprint? Now)
{
    public override string ToString() => $"a member {Kind.ToString().ToLowerInvariant()}";
}

public sealed record SetComparison(
    SetReading Reading,
    SetState State,
    ApprovedSet? Approval,
    IReadOnlyList<MemberChange> Changes,
    bool WithNewMacOS)
{
    public override string ToString() => $"{Reading.Set}: {State}, {Changes.Count} changes";
}
