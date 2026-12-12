using SwitchBoard.Machine.Contracts.Posture;

namespace SwitchBoard.Machine.Contracts.Posture;

/// <summary>
/// Redacted or full reading of one macOS security protection for API and CLI callers.
/// </summary>
public sealed record ProtectionReadingDto(
    Protection Protection,
    string Name,
    ProtectionSense Sense,
    ReadingState State,
    ReadingStanding Standing,
    string Source,
    DateTimeOffset AtUtc,
    string Detail,
    bool Verified,
    string? VerifiedOnRange,
    NotReadReason? NotReadBecause,
    string? Version,
    IReadOnlyList<string>? Members,
    int? MemberCount);

/// <summary>
/// Complete macOS posture response covering all 18 protections.
/// </summary>
public sealed record MachinePostureDto(
    string Phase,
    DateTimeOffset? LastScanAtUtc,
    string? RunningMacOsVersion,
    int ProtectedCount,
    int ExposedCount,
    int UnverifiedCount,
    int NotReadCount,
    int NotJudgedCount,
    IReadOnlyList<ProtectionReadingDto> Readings);
