using SwitchBoard.Kernel;

namespace SwitchBoard.Network.Domain.Connectivity;

/// <summary>
/// Automatic recovery cannot be enabled while the durable circuit breaker is tripped.
/// </summary>
public sealed record RecoveryCircuitOpenError(RecoveryPolicyId PolicyId)
    : Error(ErrorCode.Conflict, $"Recovery policy '{PolicyId}' cannot enter Auto mode while the recovery circuit breaker is open.");

/// <summary>
/// The recovery circuit breaker is already tripped.
/// </summary>
public sealed record RecoveryCircuitAlreadyTrippedError(RecoveryPolicyId PolicyId)
    : Error(ErrorCode.Conflict, $"Recovery policy '{PolicyId}' circuit breaker is already tripped.");

/// <summary>
/// The recovery circuit breaker is not currently tripped and does not require a reset.
/// </summary>
public sealed record RecoveryCircuitNotTrippedError(RecoveryPolicyId PolicyId)
    : Error(ErrorCode.Conflict, $"Recovery policy '{PolicyId}' circuit breaker is not currently tripped.");

/// <summary>
/// A connectivity or recovery transition was rejected by the current state.
/// </summary>
public sealed record RecoveryActionRejectedError(string Action, string Reason)
    : Error(ErrorCode.Conflict, $"Recovery action '{Action}' was rejected: {Reason}", Reason);
