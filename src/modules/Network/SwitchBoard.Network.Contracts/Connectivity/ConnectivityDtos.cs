namespace SwitchBoard.Network.Contracts.Connectivity;

public sealed record ObservedRouteDto(
    string Destination,
    string Gateway,
    string InterfaceName,
    string Flags,
    bool IsDefault,
    bool IsIpv6);

public sealed record RouteSurveyDto(
    DateTimeOffset ObservedAtUtc,
    string? PrimaryInterface,
    int RouteCount,
    bool Truncated,
    IReadOnlyList<ObservedRouteDto> Routes);

public sealed record ProbeEvidenceDto(
    string Probe,
    string? LastOutcome,
    int ConsecutiveFailures,
    int ConsecutiveSuccesses);

public sealed record RecoveryStatusDto(
    RecoveryMode Mode,
    string Phase,
    bool CircuitTripped,
    int EscalationLevel,
    int RecentActionCount,
    string? LastFault,
    DateTimeOffset UpdatedAtUtc,
    string HealthPhase,
    string? HealthDetail,
    IReadOnlyList<ProbeEvidenceDto> Probes);

public sealed record LeakAuditFindingDto(
    string Code,
    string Severity,
    string Summary,
    string? Detail = null);

public sealed record LeakAuditResultDto(
    DateTimeOffset EvaluatedAtUtc,
    bool Clean,
    IReadOnlyList<string> MissingEvidence,
    IReadOnlyList<LeakAuditFindingDto> Findings);
