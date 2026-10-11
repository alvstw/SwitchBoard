using SwitchBoard.Network.Contracts.Connectivity;

namespace SwitchBoard.Network.Domain.Connectivity;

/// <summary>
/// The monitor came to another diagnosis. Published once for each change, never for each answer: answers stay
/// inside the monitor.
/// </summary>
/// <param name="At">When, on the wall clock.</param>
public sealed record NetworkDiagnosed(DateTimeOffset At, DiagnosisChange Change);

/// <summary>Someone set the recovery mode to another one. Published once for each change that was asked for.</summary>
public sealed record RecoveryModeChanged(RecoveryMode Previous, RecoveryMode Current, DateTimeOffset OccurredAt);
