using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;

namespace SwitchBoard.Network.Domain.Engine;

/// <summary>Structurally valid received reservation metadata, with no authentication or execution claim.</summary>
public sealed record RestartReservation
{
    private RestartReservation(RestartRequestId requestId, RestartOperationId operationId, RestartIntent intent,
        DateTimeOffset reservedAt, DateTimeOffset expiresAt)
    {
        RequestId = requestId;
        OperationId = operationId;
        Intent = intent;
        ReservedAt = reservedAt;
        ExpiresAt = expiresAt;
    }

    public RestartRequestId RequestId { get; }

    public RestartOperationId OperationId { get; }

    public RestartIntent Intent { get; }

    public DateTimeOffset ReservedAt { get; }

    public DateTimeOffset ExpiresAt { get; }

    public static Result<RestartReservation, Error> Create(RestartRequestId requestId, RestartOperationId operationId,
        RestartIntent? intent, DateTimeOffset reservedAt, DateTimeOffset expiresAt)
    {
        // SECURITY INVARIANT: positive reservation metadata always binds both validated identities, exact
        // intent and an ordered UTC validity interval. No expiry duration or partial identity is invented.
        if (!RestartOperationIds.IsValid(requestId.Value) || !RestartOperationIds.IsValid(operationId.Value) || intent is null
            || reservedAt == default || reservedAt.Offset != TimeSpan.Zero || expiresAt.Offset != TimeSpan.Zero || expiresAt <= reservedAt)
        {
            return new InvalidValueError("A Restart reservation requires both UUIDv7 identifiers, intent and a nonempty UTC validity interval.");
        }

        return new RestartReservation(requestId, operationId, intent, reservedAt, expiresAt);
    }
}
