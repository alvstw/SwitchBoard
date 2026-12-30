using SwitchBoard.Network.Contracts.Configuration;

namespace SwitchBoard.Network.Contracts.Routing;

public enum RoutingSelectionSource
{
    Observed = 1,
    Inferred = 2,
    Stale = 3,
    Unavailable = 4,
    Unresolved = 5,
    Dynamic = 6,
}

public enum RoutingResolutionStatus
{
    Resolved = 1,
    Unresolved = 2,
    Direct = 3,
    Reject = 4,
    Cycle = 5,
}

public enum RoutingDestinationKind
{
    Exit = 1,
    Direct = 2,
    Reject = 3,
}

public enum RouteTraceOutcome
{
    Matched = 1,
    Inconclusive = 2,
    LocalBypass = 3,
    ModeInapplicable = 4,
    InvalidInput = 5,
}

public enum PredicateTruth
{
    True = 1,
    False = 2,
    Unknown = 3,
}

public sealed record ProxyGroupSummaryDto(
    Guid Id,
    string Name,
    string SelectedProxy,
    IReadOnlyList<string> Candidates,
    RoutingSelectionSource SelectionSource = RoutingSelectionSource.Unavailable,
    string? ResolvedExit = null,
    RoutingResolutionStatus ResolutionStatus = RoutingResolutionStatus.Unresolved,
    ProxyGroupKind Kind = ProxyGroupKind.Select);

public sealed record SelectProxyResultDto(
    string GroupName,
    string SelectedProxy,
    RoutingSelectionSource SelectionSource,
    long SelectionVersion,
    DateTimeOffset ObservedAtUtc,
    DateTimeOffset? ManualOverridePauseUntilUtc);

public sealed record GlobalRoutingStateDto(
    RoutingMode RoutingMode,
    string? ConfiguredTarget,
    string? SelectedTarget,
    RoutingSelectionSource SelectionSource,
    string? ResolvedExit,
    RoutingResolutionStatus ResolutionStatus,
    IReadOnlyList<string> GroupChain,
    IReadOnlyList<string> Candidates,
    DateTimeOffset? ObservedAtUtc);

public sealed record SelectGlobalTargetResultDto(
    string SelectedTarget,
    RoutingSelectionSource SelectionSource,
    string? ResolvedExit,
    RoutingResolutionStatus ResolutionStatus,
    IReadOnlyList<string> GroupChain,
    long SelectionVersion,
    DateTimeOffset ObservedAtUtc,
    DateTimeOffset? ManualOverridePauseUntilUtc);

public sealed record RoutingRuleMapEntryDto(
    int RuleIndex,
    string TargetRef,
    string TargetKind,
    string MatcherSummary,
    RuleKind? Kind,
    string? MatchValue,
    bool NoResolve);

public sealed record RoutingGroupMapEntryDto(
    string Id,
    string Label,
    ProxyGroupKind Kind,
    IReadOnlyList<string> MemberRefs,
    string? SelectedRef,
    RoutingSelectionSource SelectionSource,
    DateTimeOffset? SelectedObservedAtUtc,
    RoutingResolutionStatus ResolutionStatus,
    IReadOnlyList<string> NestedChain);

public sealed record RoutingDestinationMapEntryDto(
    string Id,
    string Label,
    RoutingDestinationKind Kind,
    ExitProtocol? Protocol,
    int? Port,
    string? ServerHost,
    bool HasSecret,
    int ReferringRuleCount);

public sealed record RoutingMapSnapshotDto(
    string SnapshotId,
    RoutingMode RoutingMode,
    long? ActiveRevision,
    long? EffectiveRevision,
    long EngineGeneration,
    long SelectionVersion,
    DateTimeOffset ConfigUpdatedAtUtc,
    DateTimeOffset? SelectionObservedAtUtc,
    string Freshness,
    int TotalRuleCount,
    int ReturnedRuleCount,
    string? NextCursor,
    bool Truncated,
    IReadOnlyDictionary<string, int> DestinationCounts,
    IReadOnlyList<RoutingRuleMapEntryDto> Rules,
    IReadOnlyList<RoutingGroupMapEntryDto> Groups,
    IReadOnlyList<RoutingDestinationMapEntryDto> Destinations,
    GlobalRoutingStateDto? GlobalRouting = null);

public sealed record RouteTraceRequestDto(
    string Input,
    string? ProcessName = null,
    string? Network = null,
    int? DstPort = null,
    long? BaseRevision = null,
    string? DraftCanonicalSnapshotJson = null);

public sealed record RouteTraceStepDto(
    int RuleIndex,
    RuleKind Kind,
    PredicateTruth Evaluation,
    string ReasonCode,
    string Target);

public sealed record RouteTraceResultDto(
    long? SourceRevision,
    long EngineGeneration,
    RoutingMode RoutingMode,
    RouteTraceOutcome Outcome,
    int? WinningRuleIndex,
    IReadOnlyList<RouteTraceStepDto> EvaluatedSteps,
    IReadOnlyList<int> SkippedMatchingRuleIndices,
    IReadOnlyList<string> MissingEvidence,
    IReadOnlyList<string> UnsupportedPredicates,
    bool LocalAddressBypass,
    IReadOnlyList<string> GroupChain,
    string? ResolvedDestination,
    RoutingResolutionStatus DestinationStatus);
