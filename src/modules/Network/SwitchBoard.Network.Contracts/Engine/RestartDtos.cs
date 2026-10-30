namespace SwitchBoard.Network.Contracts.Engine;

/// <summary>Caller preconditions, not authenticated lifecycle evidence.</summary>
public sealed record RestartIntentDto(VerifiedNetworkState ExpectedState, long ExpectedGeneration, long ExpectedFencingEpoch);

public enum RestartOperationState
{
    Accepted = 1,
    Completed = 2,
    Uncertain = 3,
    Failed = 4,
}

public sealed record RestartReservationDto(
    Guid RequestId,
    Guid OperationId,
    RestartIntentDto Intent,
    DateTimeOffset ReservedAt,
    DateTimeOffset ExpiresAt);

public sealed record RestartOperationDto(
    Guid RequestId,
    Guid OperationId,
    RestartIntentDto Intent,
    RestartOperationState State,
    DateTimeOffset ObservedAt,
    string? Reason);
