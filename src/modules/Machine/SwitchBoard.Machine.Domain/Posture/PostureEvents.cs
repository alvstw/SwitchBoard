using SwitchBoard.Kernel;
using SwitchBoard.Machine.Contracts.Posture;

namespace SwitchBoard.Machine.Domain.Posture;

/// <summary>
/// Domain event raised when macOS security posture regresses from Protected to Exposed.
/// </summary>
public sealed record PostureRegressionDetectedEvent(
    IReadOnlyList<Protection> ExposedProtections,
    DateTimeOffset OccurredAtUtc)
    : DomainEvent(OccurredAtUtc);
