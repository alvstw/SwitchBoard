using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Contracts.Engine;

namespace SwitchBoard.Network.Domain.Engine;

/// <summary>Closed classifications; no transport or engine error text crosses this boundary.</summary>
public enum RestartOperationReason
{
    ObservationUnavailable = 1,
    ReplyMismatch = 2,
    WaitEnded = 3,
    ExecutionFailed = 4,
}

/// <summary>Received shape only. Failed means conclusive settlement, not rollback or unchanged physical state.</summary>
public sealed record RestartOperationObservation
{
    private RestartOperationObservation(RestartRequestId requestId, RestartOperationId operationId, RestartIntent intent,
        RestartOperationState state, DateTimeOffset observedAt, RestartOperationReason? reason)
    {
        RequestId = requestId;
        OperationId = operationId;
        Intent = intent;
        State = state;
        ObservedAt = observedAt;
        Reason = reason;
    }

    public RestartRequestId RequestId { get; }

    public RestartOperationId OperationId { get; }

    public RestartIntent Intent { get; }

    public RestartOperationState State { get; }

    public DateTimeOffset ObservedAt { get; }

    public RestartOperationReason? Reason { get; }

    public static Result<RestartOperationObservation, Error> Create(RestartRequestId requestId, RestartOperationId operationId,
        RestartIntent? intent, RestartOperationState state, DateTimeOffset observedAt, RestartOperationReason? reason = null)
    {
        // SECURITY INVARIANT: every observation has full correlation, UTC time and a closed reason shape;
        // a missing/unknown state or arbitrary broker text cannot become successful evidence.
        if (!RestartOperationIds.IsValid(requestId.Value) || !RestartOperationIds.IsValid(operationId.Value) || intent is null
            || !Enum.IsDefined(state) || observedAt == default || observedAt.Offset != TimeSpan.Zero
            || (reason is { } known && !Enum.IsDefined(known))
            || (state is RestartOperationState.Accepted or RestartOperationState.Completed ? reason is not null : reason is null)
            || (state == RestartOperationState.Failed && reason != RestartOperationReason.ExecutionFailed)
            || (state == RestartOperationState.Uncertain && reason == RestartOperationReason.ExecutionFailed))
        {
            return new InvalidValueError("A Restart observation requires both UUIDv7 identifiers, intent, known state, UTC time and the state's reason shape.");
        }

        return new RestartOperationObservation(requestId, operationId, intent, state, observedAt, reason);
    }

    public static string Describe(RestartOperationReason reason) => reason switch
    {
        RestartOperationReason.ObservationUnavailable => "The Restart operation could not be observed; replay the retained identifiers and intent.",
        RestartOperationReason.ReplyMismatch => "The Restart reply did not match the retained identifiers and intent; the operation is unconfirmed.",
        RestartOperationReason.WaitEnded => "Waiting for the Restart operation ended; replay the retained identifiers and intent.",
        RestartOperationReason.ExecutionFailed => "The Restart authority conclusively reported failure; this does not imply rollback.",
        _ => throw new ArgumentOutOfRangeException(nameof(reason)),
    };
}
