using SwitchBoard.Kernel;

namespace SwitchBoard.Network.Domain.Engine;

/// <summary>
/// The managed engine started and passed live startup health verification.
/// </summary>
public sealed record EngineStartedEvent(
    long EngineGeneration,
    int Pid,
    DateTimeOffset OccurredAtUtc)
    : DomainEvent(OccurredAtUtc);

/// <summary>
/// The managed engine entered a faulted state requiring repair or administrator intervention.
/// </summary>
public sealed record EngineFaultedEvent(
    EngineFaultKind FaultKind,
    string Reason,
    DateTimeOffset OccurredAtUtc)
    : DomainEvent(OccurredAtUtc);

/// <summary>
/// A staged configuration revision passed live verification and became the active last-known-good revision.
/// </summary>
public sealed record ConfigRevisionCommittedEvent(
    long Revision,
    long PreviousGoodRevision,
    DateTimeOffset OccurredAtUtc)
    : DomainEvent(OccurredAtUtc);

/// <summary>
/// The network guard tunnel and session DNS override were unsealed.
/// </summary>
public sealed record GuardUnsealedEvent(
    string Actor,
    long OperationId,
    DateTimeOffset OccurredAtUtc)
    : DomainEvent(OccurredAtUtc);
