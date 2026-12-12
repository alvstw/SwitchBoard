using SwitchBoard.Kernel;

namespace SwitchBoard.Machine.Domain.Tampering;

/// <summary>
/// Domain event raised when an operator approves a watched-set inventory into a baseline.
/// </summary>
public sealed record MachineBaselineApprovedEvent(
    MachineBaselineId BaselineId,
    Fingerprint Digest,
    string ApprovedBy,
    DateTimeOffset OccurredAtUtc)
    : DomainEvent(OccurredAtUtc);
