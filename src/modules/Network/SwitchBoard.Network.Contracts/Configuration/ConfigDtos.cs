namespace SwitchBoard.Network.Contracts.Configuration;

public enum SecretOwnerKind
{
    Exit = 1,
    ProxyProvider = 2,
    RuleProvider = 3,
}

public enum ConfigApplyOutcome
{
    Pending = 1,
    Committed = 2,
    Rejected = 3,
    RolledBack = 4,
    RollbackFailed = 5,
}

public enum MaterializedAssetKind
{
    Geodata = 1,
    ProxyProvider = 2,
    RuleProvider = 3,
}

public enum SecretChangeAction
{
    Keep = 1,
    Replace = 2,
    Remove = 3,
}

/// <summary>
/// Write-only owner-bound secret mutation submitted alongside a configuration change (ADR-013).
/// </summary>
// SECURITY INVARIANT: INV-SECRETS-ISOLATED
// Redacts secret payload in ToString().
public sealed record SecretChangeDto(
    SecretOwnerKind OwnerKind,
    Guid OwnerId,
    SecretChangeAction Action,
    string? PayloadJson = null)
{
    public override string ToString() => $"SecretChangeDto({OwnerKind}, {OwnerId:D}, {Action})";
}

/// <summary>
/// Backend-computed effective settings projection distinguishing requested vs active Strategy 2 behavior.
/// </summary>
public sealed record EffectiveConfigProjectionDto(
    bool EffectiveTunnelEnable,
    bool EffectiveAutoRoute,
    string? AutoRouteOverrideReason,
    bool FaultReleaseTimeoutEffective,
    IReadOnlyList<string> EffectiveEngineTunnelRoutes,
    IReadOnlyList<string> EffectiveGuardTunnelRoutes,
    IReadOnlyList<string> EffectiveRouteExclusions,
    string? EffectiveSessionDnsTarget);

/// <summary>
/// Durable readback for an asynchronous configuration apply or rollback operation (ADR-013).
/// </summary>
public sealed record ConfigOperationStatusDto(
    Guid OperationId,
    long OperationVersion,
    string Phase,
    ConfigApplyOutcome Outcome,
    long CandidateRevision,
    long? CommittedRevision,
    long? PreviousGoodRevision,
    long? EffectiveRevision,
    long EngineGeneration,
    long? RollbackTargetRevision,
    string? FailureCode,
    DateTimeOffset StartedAtUtc,
    DateTimeOffset? CompletedAtUtc,
    int VerificationDurationSeconds,
    bool LiveEvidenceReady,
    DateTimeOffset ObservedAtUtc,
    string? Detail = null);

/// <summary>
/// Secret-free canonical snapshot of one retained configuration revision for diffing.
/// </summary>
public sealed record ConfigRevisionDetailDto(
    long RevisionNumber,
    string CanonicalSnapshotSha256Hex,
    bool RequiresRestart,
    string CreatedBy,
    string Summary,
    DateTimeOffset CreatedAtUtc,
    bool MaterializedOnRoot,
    bool IsActive,
    bool IsPreviousGood,
    string CanonicalSnapshotJson);

/// <summary>
/// Secret-free preview produced by the one-time legacy configuration importer (Phase 3).
/// </summary>
public sealed record ConfigImportPreviewDto(
    bool Valid,
    string? CanonicalSnapshotJson,
    int ExtractedSecretCount,
    IReadOnlyList<string> StrippedManagedKeys,
    IReadOnlyList<string> Warnings,
    IReadOnlyList<string> Errors);

public sealed record NetworkConfigSummaryDto(
    long? ActiveRevision,
    long? PreviousGoodRevision,
    TrafficMode? TrafficMode,
    GuardMode? GuardMode,
    GuardFaultPolicy? GuardFaultPolicy,
    int? FaultReleaseTimeoutSeconds,
    bool? BlockIpv6WhenEngineIpv6Disabled,
    int? ProxyPort,
    RoutingMode? RoutingMode,
    TunnelStack? TunnelStack,
    DnsResolutionMode? DnsResolutionMode,
    int ExitCount,
    int ProxyProviderCount,
    int ProxyGroupCount,
    int RuleProviderCount,
    int RuleCount,
    IReadOnlyList<string> Warnings,
    string? CanonicalSnapshotJson,
    string? GlobalTarget = null);

public sealed record ConfigRevisionSummaryDto(
    long RevisionNumber,
    string CompiledSha256Hex,
    bool RequiresRestart,
    string CreatedBy,
    string Summary,
    DateTimeOffset CreatedAtUtc,
    bool MaterializedOnRoot,
    bool IsActive,
    bool IsPreviousGood);

public sealed record ConfigValidationResultDto(
    bool Valid,
    bool RequiresRestart,
    string? CompiledSha256Hex,
    IReadOnlyList<string> Warnings,
    IReadOnlyList<string> Errors);

public sealed record ConfigApplyResultDto(
    Guid OperationId,
    long CandidateRevision,
    long ActiveRevision,
    ConfigApplyOutcome Outcome,
    bool RequiresRestart,
    string? Detail,
    IReadOnlyList<string> Warnings);

public sealed record MaterializedAssetDto(
    MaterializedAssetKind AssetKind,
    string Name,
    string Sha256Hex,
    long SizeBytes,
    string? SourcePinnedVersion,
    DateTimeOffset PromotedAtUtc);

public sealed record GeodataStatusDto(
    IReadOnlyList<MaterializedAssetDto> Installed,
    IReadOnlyList<GeodataKind> RequiredByActiveConfig);

public sealed record ProvidersStatusDto(
    IReadOnlyList<MaterializedAssetDto> ProxyProviders,
    IReadOnlyList<MaterializedAssetDto> RuleProviders);
