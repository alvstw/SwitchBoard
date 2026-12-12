using SwitchBoard.Kernel;

namespace SwitchBoard.Platform.Contracts.Audit;

public sealed record ControlAuditEntryDto(
    Guid Id,
    long Sequence,
    DateTimeOffset OccurredAtUtc,
    string Actor,
    ControlActionKind ActionKind,
    string Target,
    bool Succeeded,
    string PreviousDigestHex,
    string EntryDigestHex,
    string? Detail = null);

public static class AuditLimits
{
    public const int MaxActorLength = 128;
    public const int MaxTargetLength = 256;
    public const int MaxDetailLength = 512;
    public const int DigestHexLength = 64;
    public const string GenesisPreviousDigestHex = "0000000000000000000000000000000000000000000000000000000000000000";
}

/// <summary>
/// Read-only status of SwitchBoard's signed external release feed and update policy (ADR-012).
/// </summary>
public sealed record UpdateStatusDto(
    string Channel,
    string Mode,
    string? FeedBaseUrl,
    string? CurrentVersion,
    string? AvailableVersion,
    string? AvailableChannel,
    bool SignatureVerified,
    bool UpdateEligible,
    string? ReleaseNotesSummary,
    long? ManifestSequence,
    DateTimeOffset? ExpiresAtUtc,
    DateTimeOffset? LastCheckedAtUtc,
    string? LastError);
