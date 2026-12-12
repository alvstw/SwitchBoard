using SwitchBoard.Kernel;

namespace SwitchBoard.Network.Domain.Engine;

/// <summary>
/// The managed engine supervisor or engine process is currently unreachable or stopped.
/// </summary>
public sealed record EngineUnavailableError(string Message, string? Detail = null)
    : Error(ErrorCode.Unavailable, Message, Detail);

/// <summary>
/// An engine lifecycle, revision, guard, or reconciliation operation was rejected by the current state.
/// </summary>
public sealed record EngineOperationRejectedError(string Operation, string Reason)
    : Error(ErrorCode.Conflict, $"Engine operation '{Operation}' was rejected: {Reason}", Reason);

/// <summary>
/// The pinned engine binary failed SHA-256, ownership, or architecture integrity verification.
/// </summary>
public sealed record BinaryIntegrityError(string Message, string? Detail = null)
    : Error(ErrorCode.SecurityViolation, Message, Detail);
