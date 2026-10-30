using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Domain.Engine;

namespace SwitchBoard.Network.Application.Engine;

internal static class RestartMappings
{
    internal static RestartIntentDto ToDto(this RestartIntent intent) =>
        new(intent.ExpectedState, intent.ExpectedGeneration, intent.ExpectedFencingEpoch);

    internal static RestartReservationDto ToDto(this RestartReservation reservation) =>
        new(reservation.RequestId.Value, reservation.OperationId.Value, reservation.Intent.ToDto(), reservation.ReservedAt, reservation.ExpiresAt);

    internal static RestartOperationDto ToDto(this RestartOperationObservation observation) =>
        new(observation.RequestId.Value, observation.OperationId.Value, observation.Intent.ToDto(), observation.State,
            observation.ObservedAt, observation.Reason is { } reason ? RestartOperationObservation.Describe(reason) : null);
}
