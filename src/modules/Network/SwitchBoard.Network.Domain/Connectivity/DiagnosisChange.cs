using SwitchBoard.Network.Contracts.Connectivity;

namespace SwitchBoard.Network.Domain.Connectivity;

/// <summary>
/// The diagnosis became another one. It carries the evidence it was made from, which is all that is needed to
/// make it again, and what it calls for, which in watch mode is recorded and not done.
/// </summary>
/// <param name="Previous">The diagnosis before, or null for the first one the monitor makes.</param>
/// <param name="At">When, on the monitor's own clock.</param>
public sealed record DiagnosisChange(Diagnosis? Previous, Diagnosis Current, FollowUp Follows, Evidence Evidence, TimeSpan At);
