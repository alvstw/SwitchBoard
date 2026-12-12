using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Connectivity;

namespace SwitchBoard.Network.Domain.Connectivity;

/// <summary>
/// The network recovery mode was changed.
/// </summary>
public sealed record RecoveryModeChangedEvent(
    RecoveryPolicyId PolicyId,
    RecoveryMode PreviousMode,
    RecoveryMode CurrentMode,
    bool CircuitTripped,
    DateTimeOffset OccurredAtUtc)
    : DomainEvent(OccurredAtUtc);

/// <summary>
/// The automatic recovery circuit breaker tripped after exceeding the recovery rate limit or escalation ceiling.
/// </summary>
public sealed record RecoveryCircuitTrippedEvent(
    RecoveryPolicyId PolicyId,
    RecoveryMode Mode,
    DateTimeOffset OccurredAtUtc)
    : DomainEvent(OccurredAtUtc);

/// <summary>
/// An operator explicitly reset the tripped automatic recovery circuit breaker.
/// </summary>
public sealed record RecoveryCircuitResetEvent(
    RecoveryPolicyId PolicyId,
    string Actor,
    RecoveryMode Mode,
    DateTimeOffset OccurredAtUtc)
    : DomainEvent(OccurredAtUtc);

/// <summary>
/// The network connectivity diagnosis changed to a new settled phase.
/// </summary>
public sealed record NetworkDiagnosisChangedEvent(
    HealthPhase PreviousDiagnosis,
    HealthPhase CurrentDiagnosis,
    string Detail,
    DateTimeOffset OccurredAtUtc)
    : DomainEvent(OccurredAtUtc);
