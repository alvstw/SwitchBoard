using SwitchBoard.Machine.Contracts.Tampering;

namespace SwitchBoard.Machine.Contracts.Tampering;

public sealed record WatchedMemberDto(
    string Identity,
    string Fingerprint,
    string? Detail = null);

public sealed record WatchedSetMembersDto(
    WatchedSet Set,
    SetState State,
    string Source,
    DateTimeOffset ObservedAtUtc,
    string? ObservedInventoryDigest,
    string? NotReadReason,
    int TotalMemberCount,
    int ReturnedMemberCount,
    string? NextCursor,
    bool Truncated,
    IReadOnlyList<WatchedMemberDto> Members);

public sealed record MemberChangeDto(
    MemberChangeKind Kind,
    string Identity,
    string? ApprovedFingerprint,
    string? CurrentFingerprint);

public sealed record WatchedSetComparisonDto(
    WatchedSet Set,
    SetState State,
    string Source,
    DateTimeOffset ObservedAtUtc,
    bool Verified,
    string? VerifiedOnRange,
    string? NotReadReason,
    DateTimeOffset? ApprovedAtUtc,
    string? ApprovedBy,
    string? ApprovedOnMacOsVersion,
    int ObservedMemberCount,
    bool WithNewMacOs,
    IReadOnlyList<MemberChangeDto> Changes);

public sealed record MachineTamperingDto(
    string Phase,
    DateTimeOffset? LastScanAtUtc,
    string? ObservedInventoryDigest,
    string? BaselineAnchorDigest,
    string? RootPinnedDigest,
    string? AnchorStatus,
    int NotUnderstoodRowCount,
    IReadOnlyList<WatchedSetComparisonDto> Sets);

/// <summary>
/// Result of preparing a fresh-scan seen-digest baseline approval in Daemon before operator local.sock pinning.
/// </summary>
public sealed record PreparedBaselineApprovalDto(
    Guid BaselineId,
    string ObservedInventoryDigest,
    string ComputedAnchorDigest,
    int ApprovedSetCount,
    DateTimeOffset ApprovedAtUtc);
